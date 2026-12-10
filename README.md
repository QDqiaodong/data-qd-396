# Live telemetry record framing

A trusted local TCP ingest service extracts device records from fragmented byte streams. Each request is one JSON line. Send `{"op":"feed","data":"..."}` with hex fragments and receive any completed records as raw hex with their generation. Send `{"op":"reload","expected":0,"delimiter":0}` to move from line feed to NUL. Delimiters may be NUL, line feed or ASCII record separator. A record binds the current generation on its first byte, including an empty record's delimiter. Existing partial records keep the old delimiter. An oversized record reports a single error and discards through its own delimiter. Partial records are session-local and disappear on disconnect.

## Online worker handoff

`handoff.py` runs the same framing across processes. A long-lived **service process** owns both listening sockets and every device TCP connection; the actual `feed`/`reload` work runs in a separate **worker child process**. A candidate worker can be staged and then take over without any device reconnecting:

- `{"op":"workers"}` returns `service_pid`, `active_pid` (the worker handling `feed`) and `candidate_pid` (`null` when no candidate is staged).
- `{"op":"stage"}` starts a takeover candidate and returns `{"candidate_pid":...}`. A second stage while one is pending returns `{"error":"candidate pending"}`. The active worker keeps serving while the candidate waits.
- `{"op":"switch","candidate_pid":...}` transfers the live profile generation/delimiter and every connection's framer state (half records, in-progress oversized discards included) to the candidate, then makes it active and lets the old worker exit before returning `{"active_pid":...}`. An unknown pid gives `unknown candidate`; a candidate that already died gives `candidate exited`, clears it and leaves the active worker and all connections in service.

At switch time the service process holds the device sockets, so a half-sent JSON request line, an unread reply and a half/discarded record all survive on the original connection. A `reload` acknowledged while a candidate is staged carries its generation and delimiter into the takeover; stale `expected` values stay rejected. The service process and both listeners stay up throughout.

## Recoverable rolling archive

Start the same service with `--archive-dir DIR` to enable durable numbering and two-reader page recovery:

```sh
python3 -B handoff.py --archive-dir /var/lib/telemetry-archive \
  --port 7700 --management-port 7701
```

Omitting `--archive-dir` preserves the original in-memory protocol and responses. In archive mode the record byte limit defaults to 1024; `--limit N` still overrides it. The original delimiters (`10`, `0`, `30`), generation checks, envelope limits and per-connection framing state are unchanged.

A successful `feed` keeps its original `records` list and adds `archive_ids`. Each id corresponds, in response order, to one successfully decoded record; half records and oversized errors receive no id. Ids start at 1, are globally consecutive, and all successful records from one request receive consecutive ids in one atomic archive update. The archived raw record bytes, generation, id, and the latest successfully reloaded `(generation, delimiter)` are fsynced before the device reply is sent and survive a SIGKILL of the whole service group. A request whose reply was not sent is therefore recovered as either the complete request batch or no part of that batch.

The management connection also accepts:

```json
{"op":"read","reader":"a","start":400,"count":128}
```

- `reader` is `"a"` or `"b"`; `start` is a positive id; `count` is 1–256.
- New pages only expose the latest 512 records. A `start` before that window returns `{"error":"archive gap","first":<first window id>}`.
- A `start` beyond the latest id returns `{"page":null,"records":[]}`.
- A non-empty page returns `{"page":"<token>","records":[{"id":...,"generation":...,"record":"<hex bytes>"}]}`.
- Each reader has at most one outstanding page. While it is outstanding, every valid `read` for that reader returns the same token and complete original records, even after those ids leave the 512-record window.
- `{"op":"ack","reader":"a","page":"<token>"}` releases only reader `a`'s current page and returns `{"acked":true}`. Unknown, stale or another reader's token returns `{"error":"unknown page"}` and releases nothing.
- The two readers' pages may overlap. Acknowledging one does not affect the other's pinned page. Unacked pages pin their own up-to-256 records; writes and window advancement continue indefinitely.

The archive directory contains one atomically replaced binary state file plus a zero-length flock file; temporary files are removed on startup. At quiescence the retained state is bounded by the 512-record window and the two pinned pages (at most 1024 maximum-size records), keeping the total length of files in the directory below 1.75 MiB.

Python 3.11 standard library. The synthetic demo changes the boundary on one TCP connection and recovers after an oversized record.

```sh
python3 -B -m unittest -v
python3 -B demo.py
python3 -B framing.py --port 7700
python3 -B handoff.py --port 7700 --management-port 7701
python3 -B handoff.py --archive-dir ./archive --port 7700 --management-port 7701
```
