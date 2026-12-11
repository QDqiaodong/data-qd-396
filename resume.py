"""Byte-position resume feeds for the four fixed devices (d0..d3).

Unlike the connection-local ``feed`` framer, a resume device owns a single
logical byte stream whose position, partial record, oversized-discard state
and last acknowledged reply are durable in the rolling archive.  A
reconnecting device continues at ``next_offset``; replaying the exact last
successful request returns the original response field for field.
"""

from __future__ import annotations

import copy
import hashlib
from typing import Dict, Tuple

from archive import (
    MAX_OFFSET,
    RESUME_DEVICES,
    ArchiveError,
    ArchiveStore,
    ResumeState,
)
from framing import Framer


class ResumeError(ValueError):
    """Raised for malformed resume_feed request parameters."""


def validate_resume_request(req: object) -> Tuple[str, int, bytes]:
    if not isinstance(req, dict):
        raise ResumeError("expected object")
    device = req.get("device")
    offset = req.get("offset")
    data_hex = req.get("data")
    if not isinstance(device, str) or device not in RESUME_DEVICES:
        raise ResumeError("device must be one of d0, d1, d2 or d3")
    # bool is a subclass of int; reject it explicitly.  Offsets name the next
    # byte position, so they range from 0 through 2^63-1 inclusive.
    if type(offset) is not int or isinstance(offset, bool) \
            or offset < 0 or offset > MAX_OFFSET:
        raise ResumeError("offset must be an integer from 0 to 2^63-1")
    if not isinstance(data_hex, str):
        raise ResumeError("data must be a hexadecimal string")
    try:
        data = bytes.fromhex(data_hex)
    except ValueError as error:
        raise ResumeError("data must be a hexadecimal string") from error
    if not data:
        raise ResumeError("data must decode to at least one byte")
    return device, offset, data


class _ArchiveProfile:
    """Profile adapter so a Framer binds the archive's durable generation."""

    def __init__(self, store: ArchiveStore):
        # Keep the store by reference so the framer never binds a stale
        # generation after a reload or a journal recovery.
        self.store = store

    def snapshot(self) -> Tuple[int, int]:
        return self.store.profile_snapshot


class ResumeManager:
    """Owns one Framer per fixed device and coordinates durable commits."""

    def __init__(self, store: ArchiveStore, limit: int):
        self.store = store
        self.limit = limit
        self.profile = _ArchiveProfile(store)
        states = store.resume_states()
        self.framers: Dict[str, Framer] = {
            name: self._restore_framer(states[name]) for name in RESUME_DEVICES
        }

    def _restore_framer(self, state: ResumeState) -> Framer:
        framer = Framer(profile=self.profile, limit=self.limit)
        framer.active = state.active
        framer.pending = bytearray(state.pending)
        framer.discard = state.discard
        return framer

    def _framer_fields(self, framer: Framer):
        return (
            framer.active,
            bytes(framer.pending),
            framer.discard,
        )

    def handle_request(self, req: object) -> dict:
        try:
            device, offset, data = validate_resume_request(req)
        except ResumeError as error:
            return {"error": str(error)}

        state = self.store.resume_states()[device]
        data_digest = hashlib.sha256(data).digest()

        exact_replay = (
            state.last_offset is not None
            and state.last_digest is not None
            and state.last_reply is not None
            and offset == state.last_offset
        )
        if exact_replay:
            if data_digest == state.last_digest:
                # The remembered reply survives even after its records leave
                # the rolling window.  The whole request must fit: a tail
                # beyond the current stream cannot be a replay.
                if offset + len(data) <= state.offset:
                    return self.store.materialize_resume_reply(
                        copy.deepcopy(state.last_reply))
                return {
                    "error": "offset mismatch",
                    "next_offset": state.offset,
                }
            # Same start position, different bytes: a conflict.
            return {"error": "offset mismatch", "next_offset": state.offset}

        # Any position other than the current stream head is a conflict.
        # The sole exception, an exact replay of the most recent successful
        # request starting at last_offset (<= head), was handled above.
        if offset != state.offset:
            return {"error": "offset mismatch", "next_offset": state.offset}

        end_position = offset + len(data)
        if end_position > MAX_OFFSET + 1:
            # The request's end position would leave the device beyond the
            # addressable byte range; the next byte position must stay an
            # unsigned 63-bit value.  This request cannot fit, so it is a
            # position conflict and consumes nothing.
            return {"error": "offset mismatch", "next_offset": state.offset}

        framer = self.framers[device]
        records = framer.feed(data)
        active, pending, discard = self._framer_fields(framer)
        next_offset = state.offset + len(data)

        def reply_factory(archive_ids):
            return {
                "records": copy.deepcopy(records),
                "archive_ids": list(archive_ids),
                "next_offset": next_offset,
            }

        try:
            return self.store.commit_resume_write(
                name=device,
                records=records,
                next_offset=next_offset,
                active=active,
                pending=pending,
                discard=discard,
                last_offset=offset,
                last_data=data,
                reply_factory=reply_factory,
            )
        except (ArchiveError, OSError):
            # The durable store rejected the whole commit and kept its
            # pre-request state, including the journal tail.  Roll the
            # in-memory framer back to that committed snapshot so retrying the
            # identical request behaves as a first attempt.
            restored = self.store.resume_states()[device]
            self.framers[device] = self._restore_framer(restored)
            return {"error": "archive write failed"}

    def safe_reload(self, expected: object, delimiter: object) -> dict:
        # Reuse the same argument validation as a normal reload.
        if type(expected) is not int or type(delimiter) is not int \
                or delimiter not in (10, 0, 30):
            raise ValueError(
                "expected a generation and delimiter 0, 10 or 30"
            )
        current_generation, _ = self.store.profile_snapshot
        if current_generation != expected:
            raise ValueError("stale framing generation")
        unfinished = self.store.unfinished_resume_devices()
        if unfinished:
            return {"error": "unfinished devices", "devices": unfinished}
        new_profile = (current_generation + 1, delimiter)
        self.store.commit_profile(new_profile)
        return {"generation": new_profile[0], "delimiter": new_profile[1]}
