# Live telemetry record framing

A trusted local TCP ingest service extracts device records from fragmented byte streams. Each request is one JSON line. Send `{"op":"feed","data":"..."}` with hex fragments and receive any completed records as raw hex with their generation. Send `{"op":"reload","expected":0,"delimiter":0}` to move from line feed to NUL. Delimiters may be NUL, line feed or ASCII record separator. A record binds the current generation on its first byte, including an empty record's delimiter. Existing partial records keep the old delimiter. An oversized record reports a single error and discards through its own delimiter. Partial records are session-local and disappear on disconnect.

## Online worker handoff

`handoff.py` runs the same framing across processes. A long-lived **service process** owns both listening sockets and every device TCP connection; the actual `feed`/`reload` work runs in a separate **worker child process**. A candidate worker can be staged and then take over without any device reconnecting:

- `{"op":"workers"}` returns `service_pid`, `active_pid` (the worker handling `feed`) and `candidate_pid` (`null` when no candidate is staged).
- `{"op":"stage"}` starts a takeover candidate and returns `{"candidate_pid":...}`. A second stage while one is pending returns `{"error":"candidate pending"}`. The active worker keeps serving while the candidate waits.
- `{"op":"switch","candidate_pid":...}` transfers the live profile generation/delimiter and every connection's framer state (half records, in-progress oversized discards included) to the candidate, then makes it active and lets the old worker exit before returning `{"active_pid":...}`. An unknown pid gives `unknown candidate`; a candidate that already died gives `candidate exited`, clears it and leaves the active worker and all connections in service.

At switch time the service process holds the device sockets, so a half-sent JSON request line, an unread reply and a half/discarded record all survive on the original connection. A `reload` acknowledged while a candidate is staged carries its generation and delimiter into the takeover; stale `expected` values stay rejected. The service process and both listeners stay up throughout.

Python 3.11 standard library. The synthetic demo changes the boundary on one TCP connection and recovers after an oversized record.

```sh
python3 -B -m unittest -v
python3 -B demo.py
python3 -B framing.py --port 7700
python3 -B handoff.py --port 7700 --management-port 7701
```
