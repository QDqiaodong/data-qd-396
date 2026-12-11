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

If a durable write accepts only part of a commit and then fails (for example the disk returns ENOSPC mid-append), the client receives `{"error":"archive write failed"}` and the TCP connection stays usable. The torn journal tail is discarded and the in-memory state is never advanced, so the request has exactly the effect of never having run: no archive id is consumed, the rolling window, profile generation, any half record and its bound generation, an in-progress oversized discard and the resume position / last successful reply all remain at their pre-request values. In archive mode the connection-local framer (or, for `resume_feed`, the durable device framer) is rolled back to its last good state as part of the same rejection. After the disk fault clears, resending the identical bytes on the same connection commits normally with the original, consecutive ids; no restart or worker change is needed. A `resume_feed` that receives this error and is then killed before retrying likewise leaves no trace of the failed batch after a restart.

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

A read-only inspection call does not pin or acknowledge anything:

```json
{"op":"peek","start":400,"count":128}
```

- `start` is a positive id and `count` is 1–256. The single reply is `{"records":[...]}`, with the same `id` / `generation` / `record` fields and the same current 512-record window boundary as `read`; invalid parameters return `error`.
- A `start` before the window returns `{"error":"archive gap","first":<first window id>}`; a `start` at or beyond the next id returns an empty `records` list. `peek` never returns a page token, never creates or releases a reader page, and never writes the journal.
- It observes only committed state. Records of a write still in flight (even one whose partial bytes have already reached the disk) never appear, and previously visible ids are never reported as a gap. Because `peek` takes only the in-memory state lock and never waits on disk I/O, it answers promptly — within one second — on an independent management connection while an archive write is blocked waiting for the disk.

### Content redaction

```json
{"op":"redact","ids":[400,401]}
```

- `ids` is a list of 1–32 distinct positive integers. Each id must still be addressable: inside the current 512-record window, inside one of the two outstanding (unacked) reader pages, or inside one of the four fixed devices' most recent successful `resume_feed` reply. If any id is outside all of those, the whole batch returns `{"error":"unknown record"}` and changes nothing. Invalid parameters return `error` and also change nothing.
- A successful reply is `{"redacted":[<ids in request order>]}`. Resubmitting ids that are already redacted but still in scope succeeds with the same result.
- Redaction keeps each id, generation, position and archive ordering. In `read`/`peek` the selected entries keep `id` and `generation`; their `record` is `null` and they carry `"redacted":true`. An outstanding page keeps its original token, its acknowledgement rules and its unselected records are unchanged. After an id slides out of the window, `peek` still reports `archive gap` by the usual rule.
- When a fixed device resends its most recent request from the same start offset with identical bytes, the original `archive_ids`, `next_offset` and unselected records are returned as before; selected records come back with `record:null` and `"redacted":true`. Sending different bytes from that start still returns `offset mismatch` and neither appends nor advances. Later input continues any half record and keeps allocating consecutive ids. Identical bytes under a different id are separate records.
- Redaction is atomic across the current window, reader pages and device resends. Its journal entry is fsynced before the reply, then the selected bytes are physically zeroed in the record data file. After the reply (and after recovery) neither the archive, the journal nor temporary files retain a recoverable copy of the selected content; identical content under other ids is untouched. If the process is killed before the successful reply the batch may or may not take effect, but any previously acknowledged data and progress stay intact; if the journal entry committed, the wipe is completed on recovery.
- Existing archives keep working (older snapshots are upgraded in place). The record content lives in a separate atomically switched data file, so a redaction request's own write volume is proportional to the batch, not the retained window.

### Single-record content damage and repair

Every v4 record keeps a SHA-256 digest of the bytes originally confirmed under its id, stored in the metadata snapshot/journal rather than in the record data file. On startup each retained record's data-file bytes are checked against its digest. If the body changed while the service was stopped (including an equal-length corruption that leaves every id, generation, offset and other piece of metadata intact), the record is flagged **damaged**. Newly written records and every healthy archive previously opened by the new format are protected this way; older v1–v3 snapshots still open and gain the protection when their state is next rewritten.

- A damaged record keeps its own id, generation, archive position and ordering; only its content is withheld. In `read` and `peek`, and when a fixed device resends its most recent `resume_feed` request byte-for-byte, the slot returns `{"id":...,"generation":...,"record":null,"damaged":true}`. Neighbouring records, page tokens, device `archive_ids`, `next_offset` and any half record are unchanged. Sending different bytes from the same start offset still returns `offset mismatch`, and an identical resend does not repair the archive. A damaged id can still be claimed or acknowledged inside a page and rolls out of the window by the usual rules.
- Damage never blocks healthy traffic: other records keep reading and writing while a slot is damaged, the bad bytes survive window rolls and restarts without ever being delivered as the original, and a damaged record that gets rewritten during data-file compaction keeps its slot, original length and damaged status.

```json
{"op":"repair_record","id":400,"record":"<original body hex>"}
```

- One id per call. The body uses the same hex encoding and the same 1024-byte maximum as an archived record and may be empty. The id must still be addressable — inside the current window, an unacked reader page, or a fixed device's last successful reply; otherwise the reply is `{"error":"unknown record"}`. An already redacted id replies `{"error":"redacted record"}` and can never be restored. Invalid parameters reply with `error`.
- The supplied bytes must equal the body originally confirmed for that id (checked against its digest, length included). A mismatch replies `{"error":"record mismatch"}` and changes nothing; the exact original replies `{"repaired":<id>}`, writes the bytes back to the record's existing data-file range and clears the damage on the next access by existing pages and device replays. Repeating the identical repair succeeds again and allocates no id. Rejections never alter records or progress.
- Repair is ordered like every other mutation. The restored bytes are fsynced in place before the journal entry, and the journal records only the id (never the content, so redaction guarantees still hold). If the whole service is force-killed before a successful reply, a restart leaves that record either still damaged or fully restored — never half fixed — while every other confirmed record, page token and device progress stays valid. Once an id is redacted, neither a restart nor another repair can bring its content back.

The archive directory contains one atomically replaced binary state file, one atomically switched record data file, an append-only journal, plus a zero-length flock file; temporary files and superseded data files are removed on startup. At quiescence the retained state is bounded by the 512-record window and the two pinned pages (at most 1024 maximum-size records), keeping the total length of files in the directory below 1.75 MiB.

## Fixed-device byte-position resume

In archive mode the four fixed devices `d0`..`d3` own durable logical byte streams that survive disconnects and whole-service restarts, independently of any TCP connection. Send

```json
{"op":"resume_feed","device":"d0","offset":128,"data":"...hex..."}
```

- `device` is one of `d0`, `d1`, `d2`, `d3`; `offset` is an integer from 0 to 2^63−1 naming the device's next byte position (starting at 0); `data` is the same hex encoding as `feed` and must decode to at least one byte. The request line, 1024-byte record limit, framing results and global archive numbering are identical to `feed`, and a successful reply is `{"records":...,"archive_ids":...,"next_offset":...}`. Every accepted byte advances the position, including bytes of half records and bytes swallowed inside an oversized discard.
- A request at the current position continues the stream. Reconnecting changes nothing about device identity. Re-sending the device's most recent successful request with the same start offset and identical bytes returns the original reply field for field, including its archive ids, even after those records have left the rolling window. Every other offset conflict — same start with different bytes, a partial resend, or skipped bytes — returns `{"error":"offset mismatch","next_offset":<current position>}` and advances nothing. Invalid parameters and requests whose end position would pass 2^63 return `error` without consuming bytes or ids. Concurrent requests for one device are explainable as some serial order.
- The position, partial record, in-progress oversized discard, bound record generation and the last successful reply are all part of the durable state. After a forced exit of the whole service group they are restored; a request whose reply never arrived takes effect as a complete batch or not at all. A torn journal tail is truncated on startup; a journal left stale by a crash during snapshot compaction is detected via its header token and reset to the snapshot.

The management connection additionally accepts `{"op":"safe_reload","expected":N,"delimiter":D}` with the same parameters and successful reply as `reload`. The generation conflict check runs first; if it passes but any resume device is not on a record boundary (a half record or an active oversized discard), the call returns `{"error":"unfinished devices","devices":[...]}` listing every such device sorted by name and changes no generation. Otherwise the generation advances and subsequent new records bind it. Connection-local `feed` half records never block `safe_reload`, an ordinary `reload` still changes generations with half records present, and both kinds of record keep the generation bound by their first byte. Resume writes, `reload` and `safe_reload` commit in one ordered critical section, so their results are explainable as a serial sequence.

Python 3.11 standard library. The synthetic demo changes the boundary on one TCP connection and recovers after an oversized record.

```sh
python3 -B -m unittest -v
python3 -B demo.py
python3 -B framing.py --port 7700
python3 -B handoff.py --port 7700 --management-port 7701
python3 -B handoff.py --archive-dir ./archive --port 7700 --management-port 7701
```
