import os
import shlex
import shutil
import subprocess

try:
    import grp  # POSIX-only; absent on Windows
except ImportError:
    grp = None

from modules.log_bridge import log_error, log_warn, log_info
from modules.elevate import run_maybe_elevated


VALID_ACTIONS = (
    "capture", "read", "filter", "stats", "fields",
    "follow", "interfaces", "glossary", "export_objects",
)

DEFAULT_MAX_OUTPUT = 200000


def _find_tshark():
    return shutil.which("tshark")


def _in_wireshark_group():
    if grp is None or not hasattr(os, "getgroups"):
        return False
    try:
        gids = os.getgroups()
        for gid in gids:
            try:
                if grp.getgrgid(gid).gr_name == "wireshark":
                    return True
            except KeyError:
                continue
        try:
            if grp.getgrnam("wireshark").gr_gid in gids:
                return True
        except KeyError:
            pass
    except Exception:
        pass
    return False


def _truthy(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes", "y", "on")
    return bool(v)


def _add_format(cmd, fmt, fields_present):
    """Append output format flags. Returns whether -T fields was used."""
    if not fmt or fmt == "text":
        return False
    if fmt == "csv":
        cmd += ["-T", "fields", "-E", "separator=,", "-E", "header=y"]
        return True
    if fmt == "fields":
        cmd += ["-T", "fields"]
        return True
    cmd += ["-T", fmt]
    return False


def _add_common_flags(cmd, args):
    if _truthy(args.get("two_pass")):
        cmd.append("-2")
    if _truthy(args.get("verbose")):
        cmd.append("-V")
    if _truthy(args.get("hex")):
        cmd.append("-x")
    if _truthy(args.get("no_resolve")):
        cmd.append("-n")
    nr = args.get("name_resolve")
    if nr:
        cmd += ["-N", str(nr)]
    od = args.get("proto_detail")
    if od:
        cmd += ["-O", str(od)]
    tf = args.get("time_format")
    if tf:
        cmd += ["-t", str(tf)]
    da = args.get("decode_as")
    if da:
        for rule in str(da).split(";"):
            rule = rule.strip()
            if rule:
                cmd += ["-d", rule]
    pref = args.get("pref")
    if pref:
        for p in str(pref).split(";"):
            p = p.strip()
            if p:
                cmd += ["-o", p]
    if _truthy(args.get("color")):
        cmd.append("--color")
    prof = args.get("profile")
    if prof:
        cmd += ["-C", str(prof)]


def _truncate(output, limit):
    if output is None:
        return ""
    if len(output) <= limit:
        return output
    head = output[:limit]
    return head + f"\n--- output truncated at {limit} bytes (total {len(output)}) ---"


def handle_tshark(args):
    action = args.get("action", "")
    file_path = args.get("file", "")
    interface = args.get("interface", "")
    filter_val = args.get("filter", "")
    duration = args.get("duration", None)
    count = args.get("count", None)
    fields = args.get("fields", "")
    format_val = args.get("format", "text") or "text"
    protocol = args.get("protocol", "tcp")
    stream_mode = args.get("stream_mode", "ascii")
    stream = args.get("stream", "0")
    objects_proto = args.get("objects_proto", "http")
    objects_dir = args.get("objects_dir", "")
    glossary_type = args.get("glossary_type", "fields")
    snaplen = args.get("snaplen", None)
    ring_buffer = args.get("ring_buffer", "")
    buffer_size = args.get("buffer_size", None)
    force_sudo = _truthy(args.get("force_sudo"))
    timeout_arg = args.get("timeout", None)
    max_output = args.get("max_output", DEFAULT_MAX_OUTPUT)
    try:
        max_output = int(max_output)
    except (TypeError, ValueError):
        max_output = DEFAULT_MAX_OUTPUT

    if not action:
        return f"Error: 'action' parameter is required. Valid actions: {', '.join(VALID_ACTIONS)}."
    if action not in VALID_ACTIONS:
        return f"Error: Unknown action '{action}'. Valid actions: {', '.join(VALID_ACTIONS)}."

    needs_file = action in ("read", "filter", "stats", "fields", "follow", "export_objects", "capture")
    if needs_file and not file_path:
        return f"Error: 'file' parameter is required for '{action}' action."

    tshark_path = _find_tshark()
    if not tshark_path:
        return (
            "Error: tshark is not installed. "
            "Install with: sudo apt install -y tshark"
        )

    cmd = [tshark_path]

    if action == "interfaces":
        cmd.append("-D")

    elif action == "glossary":
        cmd += ["-G", str(glossary_type or "fields")]

    elif action == "capture":
        cmd += ["-w", str(file_path)]
        if interface:
            cmd += ["-i", str(interface)]
        if filter_val:
            cmd += ["-f", str(filter_val)]
        if duration:
            cmd += ["-a", f"duration:{duration}"]
        if snaplen is not None:
            cmd += ["-s", str(snaplen)]
        if buffer_size is not None:
            cmd += ["-B", str(buffer_size)]
        if _truthy(args.get("no_promisc")):
            cmd.append("-p")
        if ring_buffer:
            for piece in str(ring_buffer).split(","):
                piece = piece.strip()
                if piece:
                    cmd += ["-b", piece]
        # count: default to 100 ONLY when no duration/ring_buffer is set
        if count is None:
            if not duration and not ring_buffer:
                cmd += ["-c", "100"]
        else:
            try:
                c_int = int(count)
                if c_int > 0:
                    cmd += ["-c", str(c_int)]
            except (TypeError, ValueError):
                pass
        _add_common_flags(cmd, args)

    elif action == "read":
        cmd += ["-r", str(file_path)]
        c = count if count is not None else 100
        try:
            c_int = int(c)
            if c_int > 0:
                cmd += ["-c", str(c_int)]
        except (TypeError, ValueError):
            pass
        if filter_val:
            cmd += ["-Y", str(filter_val)]
        _add_format(cmd, format_val, bool(fields))
        if fields and format_val in ("fields", "csv"):
            for f in str(fields).split(","):
                f = f.strip()
                if f:
                    cmd += ["-e", f]
        _add_common_flags(cmd, args)

    elif action == "filter":
        cmd += ["-r", str(file_path)]
        if filter_val:
            cmd += ["-Y", str(filter_val)]
        c = count if count is not None else 100
        try:
            c_int = int(c)
            if c_int > 0:
                cmd += ["-c", str(c_int)]
        except (TypeError, ValueError):
            pass
        used_fields_fmt = _add_format(cmd, format_val, bool(fields))
        if used_fields_fmt and fields:
            for f in str(fields).split(","):
                f = f.strip()
                if f:
                    cmd += ["-e", f]
        _add_common_flags(cmd, args)

    elif action == "stats":
        stat = fields.strip() if fields else "io,phs"
        # Only stats that document a filter slot get filter appended.
        # Safer behavior: only append if user explicitly chose a stat that
        # commonly accepts it (conv,*, endpoints,*, http*, dns*). Otherwise
        # warn and ignore.
        z_arg = stat
        if filter_val:
            base = stat.split(",")[0]
            if base in ("conv", "endpoints", "http", "dns", "io"):
                z_arg = f"{stat},{filter_val}"
            else:
                log_warn(f"tshark stats: '{stat}' does not accept a filter; ignoring filter")
        cmd += ["-r", str(file_path), "-q", "-z", z_arg]
        _add_common_flags(cmd, args)

    elif action == "fields":
        cmd += ["-r", str(file_path)]
        # Force -T fields if format is text but fields were given
        fmt_for_fields = format_val
        if fmt_for_fields == "text" and fields:
            fmt_for_fields = "fields"
        used_fields_fmt = _add_format(cmd, fmt_for_fields, bool(fields))
        if fields and (used_fields_fmt or fmt_for_fields in ("fields", "csv")):
            for f in str(fields).split(","):
                f = f.strip()
                if f:
                    cmd += ["-e", f]
        elif used_fields_fmt and not fields:
            return "Error: action='fields' with format=fields/csv requires 'fields' parameter."
        if filter_val:
            cmd += ["-Y", str(filter_val)]
        _add_common_flags(cmd, args)

    elif action == "follow":
        # stream may be numeric or a display-filter expression
        cmd += ["-r", str(file_path), "-q", "-z",
                f"follow,{protocol},{stream_mode},{stream}"]
        _add_common_flags(cmd, args)

    elif action == "export_objects":
        if not objects_dir:
            return "Error: 'objects_dir' parameter is required for export_objects."
        try:
            os.makedirs(objects_dir, exist_ok=True)
        except Exception as e:
            return f"Error: cannot create objects_dir '{objects_dir}': {e}"
        cmd += ["-r", str(file_path),
                "--export-objects", f"{objects_proto},{objects_dir}"]
        if filter_val:
            cmd += ["-Y", str(filter_val)]
        _add_common_flags(cmd, args)

    # Determine effective timeout
    if timeout_arg is not None:
        try:
            effective_timeout = int(timeout_arg)
        except (TypeError, ValueError):
            effective_timeout = 120
    else:
        if action == "capture" and duration:
            try:
                effective_timeout = max(120, int(duration) + 30)
            except (TypeError, ValueError):
                effective_timeout = 120
        else:
            effective_timeout = 120

    log_info(f"Running: {' '.join(shlex.quote(c) for c in cmd)}")

    # Only live capture (declared `action in capture` -> injected _need_root) may
    # need root. Structural optimization: skip sudo when the operator is in the
    # `wireshark` group (unprivileged capture works), unless force_sudo overrides.
    # The facade handles the already-root case, so no geteuid() check here.
    need_root = bool(args.get("_need_root", False))
    use_sudo = need_root and (force_sudo or not _in_wireshark_group())

    try:
        result = run_maybe_elevated(
            cmd,
            need_root=use_sudo,
            timeout=effective_timeout,
            text=True,
            return_completed=True,
        )
    except subprocess.TimeoutExpired:
        log_error("tshark command timed out", extra={"action": action})
        return f"Error: tshark command timed out after {effective_timeout} seconds."
    except FileNotFoundError:
        return "Error: tshark not found on system PATH"
    except PermissionError as e:
        log_error("Permission denied running tshark", exception=e)
        return "Error: Permission denied. Capture mode requires sudo or wireshark group membership."
    except Exception as e:
        log_error("tshark handler failed", exception=e, extra={"action": action})
        return f"Error running tshark: {e}"

    # Facade returns the SUDO_NEEDED sentinel (operator declined) or an
    # ERR_SUDO_* string instead of a CompletedProcess — pass it straight back.
    if isinstance(result, str):
        return result

    output = (result.stdout or "").strip()
    err = (result.stderr or "").strip()
    if err:
        output = (output + "\n--- stderr ---\n" + err) if output else err
    if result.returncode != 0 and not output:
        return f"tshark exited with code {result.returncode}"

    return _truncate(output if output else "(no output)", max_output)
