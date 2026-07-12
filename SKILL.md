---
name: tshark
description: "Capture, read, filter, and analyze network traffic with tshark (Wireshark CLI) — live capture, pcap triage, display/capture filters, field extraction, stream following, statistics, object export."
requires_approval: false
requires_root: conditional
category: tools
requires: {}
---

Capture live traffic or analyze pcap/pcapng files with tshark. Capture requires authorization on networks you don't own.

## Elevation
- action in capture

## Parameters
- `action` (required, string) — one of `capture` (live), `read` (dump packets), `filter` (apply display filter), `stats` (statistics), `fields` (extract fields), `follow` (reassemble a stream), `interfaces` (list -D), `glossary` (dump -G fields/protocols/dfilters/values), `export_objects` (carve files).
- `file` (optional, string) — pcap/pcapng path. Required for read/filter/stats/fields/follow/export_objects. For `capture` this is the output `-w` path (also required).
- `interface` (optional, string) — capture interface number or name (e.g. `eth0`, `1`). List with `action=interfaces`.
- `filter` (optional, string) — capture mode = BPF capture filter (e.g. `tcp port 80`); read/filter/fields = display filter (`-Y`, e.g. `http`, `tcp.port==443`). For `stats` it is appended to `-z` (only valid for stats that accept a filter, e.g. `conv,tcp`).
- `duration` (optional, integer) — capture seconds; sets `-a duration:<N>` autostop.
- `count` (optional, integer) — max packets (`-c`). Omit or set to `0` for unlimited. Default: unlimited for capture (if duration given); 100 for read/filter when not set.
- `fields` (optional, string) — comma-separated field names for extraction (`frame.time,ip.src,ip.dst`). For `action=stats`, this is the statistic name (e.g. `io,phs`, `conv,tcp`, `expert`).
- `format` (optional, string) — output format: `text` (default) | `json` | `ek` | `csv` | `pdml` | `psml` | `tabs` | `fields`. `csv` synthesizes `-T fields -E separator=, -E header=y`; you must also pass `fields` for it to produce output.
- `protocol` (optional, string) — for `action=follow`: `tcp` | `udp` | `http` | `tls` | `quic`. Default `tcp`.
- `stream_mode` (optional, string) — for `action=follow`: `ascii` | `hex` | `raw` | `ebcdic` | `yaml`. Default `ascii`.
- `stream` (optional, string) — for `action=follow`: numeric stream index OR a display-filter expression (e.g. `5` or `ip.addr==10.0.0.5 && tcp.port==80`).
- `objects_proto` (optional, string) — for `action=export_objects`: `http` | `smb` | `imf` | `tftp` | `dicom`. Default `http`.
- `objects_dir` (optional, string) — for `action=export_objects`: target directory (created if missing).
- `glossary_type` (optional, string) — for `action=glossary`: `fields` | `protocols` | `dfilters` | `values`. Default `fields`.
- `two_pass` (optional, boolean) — adds `-2` for reassembly-aware analysis.
- `verbose` (optional, boolean) — adds `-V` (full protocol tree).
- `hex` (optional, boolean) — adds `-x` (hex+ASCII dump).
- `no_resolve` (optional, boolean) — adds `-n` (disable all name resolution).
- `name_resolve` (optional, string) — `-N` flags, e.g. `mntd`.
- `proto_detail` (optional, string) — `-O` protocols list (e.g. `http,dns`).
- `time_format` (optional, string) — `-t` value: `a|ad|d|r|e|u`.
- `decode_as` (optional, string) — `-d` rule, e.g. `tcp.port==8080,http`. Repeatable as semicolon-separated list.
- `pref` (optional, string) — `-o` preference override, e.g. `tcp.desegment_tcp_streams:TRUE`. Semicolon-separated for multiple.
- `snaplen` (optional, integer) — `-s` capture snapshot length (`0` = full packet).
- `ring_buffer` (optional, string) — `-b` arg(s), e.g. `filesize:50000` or `filesize:50000,files:10` (commas become separate `-b` args).
- `buffer_size` (optional, integer) — `-B` capture buffer KB.
- `no_promisc` (optional, boolean) — `-p` (disable promiscuous mode).
- `color` (optional, boolean) — `--color` text output.
- `profile` (optional, string) — `-C` Wireshark configuration profile name.
- `force_sudo` (optional, boolean) — force sudo even when in `wireshark` group. Default `false`.
- `timeout` (optional, integer) — seconds before the subprocess is killed. Defaults to `max(120, duration+30)` for capture, else 120.
- `max_output` (optional, integer) — cap stdout returned to the model (bytes). Default 200000; output beyond is truncated with a notice.

## Flags by Switch

### Input / Output
- `-r <file>` — read offline. `-w <file>` — write raw capture (don't redirect). `-i <iface>` — capture interface. `-D` — list interfaces. `-L` — link-layer types. `-2` — two-pass. `-n` / `-N <flags>` — name resolution.

### Capture Control
- `-f <bpf>` — BPF capture filter. `-s <n>` — snaplen (`0`=full). `-p` — no promisc. `-c <n>` — packet count. `-a <cond>` — autostop (`duration|filesize|files|packets`). `-b <cond>` — ring buffer. `-B <kb>` — buffer size. `-y <type>` — link-layer.

### Display & Selection
- `-Y <expr>` — display filter (preferred). `-R <expr>` — read filter (legacy). `-C <profile>` — profile.

### Output Formatting
- `-T text|fields|json|ek|pdml|psml|tabs` — format. `-e <field>` — field with `-T fields`. `-E header=y|separator=,|quote=d|occurrence=f` — fields tuning. `-O <protos>` — selective detail. `-V` — verbose. `-x` — hex+ASCII. `-P` — summary even when writing. `-q` — quiet (used with `-z`). `-t a|ad|d|r|e|u` — timestamp. `-l` — line-buffered.

### Stats & Glossary
- `-z <stat>` — statistic. `-G fields|protocols|dfilters|values` — glossary dump. `--color` — colorize.

### Decode & Protocol
- `-d <rule>` — Decode-As. `-o <pref>` — preference override. `--enable-protocol`/`--disable-protocol`.
- `--export-objects <proto>,<dir>` — carve HTTP/SMB/IMF/TFTP/DICOM objects.
- `-z follow,<proto>,<mode>,<idx|filter>` — reassemble a stream.

## Capture vs Display Filters
**Capture filters (`-f`, BPF)** — cheap, pre-write: `host 10.0.0.5` · `net 192.168.1.0/24` · `tcp port 443` · `udp port 53` · `portrange 8000-8100` · `src host x` · `dst port 22` · `not arp` · `vlan` · `ether host aa:bb:...`.

**Display filters (`-Y`, Wireshark)** — rich, post-capture: `http` · `dns` · `tls` · `tcp.port == 443` · `ip.addr == 10.0.0.1` · `tcp.flags.syn == 1 && tcp.flags.ack == 0` · `http.request.method == "POST"` · `http.response.code == 404` · `dns.qry.name contains "example"` · `tcp.analysis.retransmission` · `frame.len > 1000` · `tls.handshake.type == 1` · `!(arp || icmp)` · `tcp contains "password"`.

## Workflow Chains

### Discover & Live Capture
- List interfaces: `action=interfaces` (runs `tshark -D`).
- Basic capture to file: `action=capture file=/tmp/cap.pcapng interface=eth0`.
- With filter + autostop: `action=capture file=/tmp/tls.pcapng interface=eth0 filter="tcp port 443" duration=60`.
- Full packets + ring buffer: `action=capture file=/tmp/ring.pcapng interface=eth0 snaplen=0 ring_buffer="filesize:50000,files:10"`.
- Live to screen, no write: same minus `file` — not supported; pass `file=/dev/null` if you really want screen-only.

### Read & Triage
- All packets: `action=read file=cap.pcapng`.
- First 50 with abs time: `action=read file=cap.pcapng count=50 time_format=ad`.
- Verbose HTTP: `action=read file=cap.pcapng filter=http verbose=true`.
- Hex dump for telnet: `action=read file=cap.pcapng filter="tcp.port==23" hex=true`.

### Filter & Narrow
- DNS queries only: `action=filter file=cap.pcapng filter="dns.flags.response == 0"`.
- POSTs: `action=filter file=cap.pcapng filter='http.request.method == "POST"'`.
- TCP retransmits: `action=filter file=cap.pcapng filter="tcp.analysis.retransmission" two_pass=true`.
- TLS Client Hellos (SNI hunt): `action=filter file=cap.pcapng filter="tls.handshake.type == 1"`.

### Extract Fields
- CSV tuples: `action=fields file=cap.pcapng fields="frame.time,ip.src,ip.dst,tcp.dstport" format=csv`.
- Requested URLs: `action=fields file=cap.pcapng filter=http.request fields="http.host,http.request.uri"`.
- DNS answers: `action=fields file=cap.pcapng filter="dns.flags.response == 1" fields="dns.qry.name,dns.a"`.
- SNI: `action=fields file=cap.pcapng filter="tls.handshake.extensions_server_name" fields="tls.handshake.extensions_server_name"`.

### Stats (`-z`)
- Protocol hierarchy: `action=stats file=cap.pcapng fields="io,phs"`.
- TCP conversations: `action=stats file=cap.pcapng fields="conv,tcp"` (filter NOT supported by all stats).
- IP endpoints: `action=stats file=cap.pcapng fields="endpoints,ip"`.
- IO over time (1s buckets): `action=stats file=cap.pcapng fields="io,stat,1"`.
- HTTP tree: `action=stats file=cap.pcapng fields="http,tree"`.
- Expert info: `action=stats file=cap.pcapng fields=expert`.
- Credentials: `action=stats file=cap.pcapng fields=credentials` (newer builds).

### Follow Streams
- TCP stream #5: `action=follow file=cap.pcapng protocol=tcp stream_mode=ascii stream=5`.
- HTTP by filter: `action=follow file=cap.pcapng protocol=http stream=ip.addr==10.0.0.5 && tcp.port==80`.
- UDP raw hex: `action=follow file=cap.pcapng protocol=udp stream_mode=hex stream=2`.

### Forensics & Hunting
- Cleartext creds heuristic: `action=filter file=cap.pcapng filter='http.authbasic || ftp.request.command == "PASS" || telnet'`.
- Payload strings: `action=fields file=cap.pcapng filter='tcp contains "password"' fields=tcp.payload`.
- Carve HTTP objects: `action=export_objects file=cap.pcapng objects_proto=http objects_dir=/tmp/http_objects`.
- User agents: `action=fields file=cap.pcapng filter=http.user_agent fields=http.user_agent`.

## Linux Specifics
**Install:** `sudo apt install -y tshark` (use this skill's INSTALL.md). Offline `-r` analysis needs no special permissions.

**Capture privileges:** Live capture requires **root** OR membership in the `wireshark` group. The handler auto-detects group membership and skips sudo when possible; set `force_sudo=true` to override. To enable non-root capture: `sudo usermod -aG wireshark $USER` then log out and back in.

**Interfaces:** `action=interfaces` lists what's available. Use the name (`eth0`) or index with `interface=`.

**Paths:** Always quote/escape paths with spaces. Capture writes raw frames; never redirect (`>`), always use `file=` (which becomes `-w`).

## Common Errors
| Error | Fix |
|---|---|
| "Permission denied" on capture | Run with `force_sudo=true` or add user to `wireshark` group |
| "There are no interfaces..." | Verify with `ip link show`; needs sudo for `-D` on some systems |
| Drops on busy link | Raise `buffer_size`; lower `snaplen`; use `ring_buffer` |
| "command not found" | Install via this skill |
| TCP streams truncated | Set `two_pass=true` or `pref=tcp.desegment_tcp_streams:TRUE` |
| `-T fields` produces nothing | You must also supply `fields=` |

## LLM Guidance
Offline file analysis through this skill never needs sudo — pass the pcap path with the appropriate `action` (read/filter/stats/fields/follow/export_objects) and the handler runs unprivileged with `-r`. Live capture is the only path that may need elevation, and it surfaces that via this skill's own `force_sudo` parameter, not via a shell wrapper. Common offline analyses (protocol hierarchy stats with `fields=io,phs`, conversation summaries, field extraction) are all available via the `action`/`fields` parameters — don't reach for a generic shell to get them, and never shell-prefix `sudo` to a pcap-read command.

## Notes
- For capture, prefer `file=*.pcapng` then analyze offline — re-running filters on a saved file is faster and repeatable.
- `two_pass=true` is required for stats/filters depending on reassembly (e.g. response codes tied to requests).
- `no_resolve=true` speeds up analysis; use `name_resolve` selectively.
- Capture filters (BPF, `filter` in capture mode) and display filters (`-Y`, `filter` in read/filter/fields mode) are different syntaxes — don't mix.
- `action=export_objects` carves transferred files (images, executables, docs) out of a capture.
- `action=stats fields=expert` is fast triage for noisy captures — surfaces resets, retransmits, malformed packets.
- Output above `max_output` bytes is truncated and a notice is appended.
