"""Fail-closed resource preflight checks for a requested local scope."""

from __future__ import annotations

import os
import ipaddress
import re
import subprocess
import sys
import stat
from pathlib import Path
from typing import Protocol

from .registry import Registry, TERMINAL_STATES


class PortObserver(Protocol):
    def listening_pids(self, ports: list[int]) -> dict[int, list[int]]: ...


class LocalPortObserver:
    """Read local TCP and UDP listeners. This adapter cannot control processes."""

    @staticmethod
    def _windows_netstat() -> str:
        import ctypes

        buffer = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
        if length <= 0 or length >= len(buffer):
            raise RuntimeError("trusted Windows system directory is unavailable")
        executable = Path(buffer.value) / "netstat.exe"
        if not executable.is_file():
            raise RuntimeError("trusted netstat executable is unavailable")
        return str(executable)

    @staticmethod
    def _posix_ss() -> str:
        for candidate in ("/usr/sbin/ss", "/usr/bin/ss", "/sbin/ss", "/bin/ss"):
            if Path(candidate).is_file():
                return candidate
        raise RuntimeError("trusted ss executable is unavailable")

    @staticmethod
    def _darwin_lsof() -> str:
        return LocalPortObserver._trusted_darwin_tool("/usr/sbin/lsof")

    @staticmethod
    def _darwin_netstat() -> str:
        return LocalPortObserver._trusted_darwin_tool("/usr/sbin/netstat")

    @staticmethod
    def _trusted_darwin_tool(name: str) -> str:
        executable = Path(name)
        try:
            for path in (executable, *executable.parents):
                info = path.lstat()
                if (
                    info.st_uid != 0
                    or info.st_mode & 0o022
                    or stat.S_ISLNK(info.st_mode)
                ):
                    raise OSError("untrusted lsof path")
            if not executable.is_file() or not os.access(executable, os.X_OK):
                raise OSError("lsof is not executable")
        except OSError as exc:
            raise RuntimeError("trusted lsof executable is unavailable") from exc
        return str(executable)

    def _darwin_listening_pids(self, ports: list[int]) -> dict[int, list[int]]:
        visible = self._darwin_lsof_pids(ports)
        occupied = self._darwin_inventory(ports)
        # Union both snapshots. Never erase a listener because the second scan
        # raced exit, or accept visible co-owners as proof no hidden owner exists.
        for port, kernel_pids in occupied.items():
            if kernel_pids - set(visible[port]):
                visible[port] = sorted(set(visible[port]) | {-1})
        return visible

    def _darwin_inventory(self, ports: list[int]) -> dict[int, set[int]]:
        """Project native occupancy, not socket identity or multiplicity.

        The consumed -anlv schema has no attested stable unique socket key.
        Shared endpoints (including SO_REUSEPORT) and identical rows are valid
        occupancy evidence. Union their PID hints; never infer FREE from repeats.
        Do not interpret gencnt as a stable socket identity. lsof separately
        validates its process/descriptor owner-attribution identities.
        """
        executable = self._darwin_netstat()
        found = {port: set() for port in ports}
        headers = {
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat pid epid state options gencnt flags flags1 usecnt rtncnt fltrs": "pid_epid",
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat process:pid state options gencnt flags flags1 usecnt rtncnt fltrs": "process_pid",
        }
        states = {
            "CLOSED",
            "LISTEN",
            "SYN_SENT",
            "SYN_RCVD",
            "ESTABLISHED",
            "CLOSE_WAIT",
            "FIN_WAIT_1",
            "CLOSING",
            "LAST_ACK",
            "FIN_WAIT_2",
            "TIME_WAIT",
        }
        try:
            for protocol in ("tcp", "udp"):
                result = subprocess.run(
                    [executable, "-anlv", "-p", protocol],
                    capture_output=True,
                    timeout=5,
                    check=False,
                    env={"LC_ALL": "C", "LANG": "C"},
                )
                if (
                    not isinstance(result.stdout, bytes)
                    or not isinstance(result.stderr, bytes)
                    or result.returncode != 0
                    or result.stderr
                ):
                    raise ValueError("failed kernel inventory")
                stdout = result.stdout.decode("utf-8", errors="strict")
                if not stdout.endswith("\n"):
                    raise ValueError("failed kernel inventory")
                if any(
                    character.isspace() and character not in {" ", "\n"}
                    for character in stdout
                ):
                    raise ValueError("invalid kernel inventory whitespace")
                lines = stdout[:-1].split("\n")
                if (
                    len(lines) < 2
                    or lines[0] != "Active Internet connections (including servers)"
                ):
                    raise ValueError("unrecognized kernel inventory header")
                if any(character.isspace() and character != " " for character in lines[1]):
                    raise ValueError("unrecognized kernel inventory header")
                schema = headers.get(" ".join(lines[1].split()))
                if schema is None:
                    raise ValueError("unrecognized kernel inventory header")
                for line in lines[2:]:
                    if any(character.isspace() and character != " " for character in line):
                        raise ValueError("invalid kernel socket whitespace")
                    tokens = list(re.finditer(r"\S+", line))
                    parts = [token.group() for token in tokens]
                    tcp = protocol == "tcp"
                    base_fields = 6 if tcp else 5
                    if len(parts) < base_fields or parts[0] not in {
                        protocol + "4",
                        protocol + "6",
                        protocol + "46",
                    }:
                        raise ValueError("incomplete kernel socket row")
                    if not all(re.fullmatch("[0-9]+", x) for x in parts[1:3]):
                        raise ValueError("invalid queues")
                    if tcp and parts[5] not in states:
                        raise ValueError("invalid kernel TCP state")
                    tail = parts[base_fields:]
                    if schema == "pid_epid":
                        if len(tail) != 14 or not all(
                            re.fullmatch("[0-9]+", x)
                            for x in tail[:6] + tail[11:]
                        ) or not all(
                            re.fullmatch("[0-9a-fA-F]+", x) for x in tail[6:11]
                        ):
                            raise ValueError("invalid kernel socket metadata")
                        pid_text = tail[4]
                    else:
                        if len(tail) < 13:
                            raise ValueError("incomplete kernel socket row")
                        process_start = base_fields + 4
                        process_end = len(parts) - 8
                        process_pid = line[
                            tokens[process_start].start() : tokens[process_end - 1].end()
                        ]
                        process, separator, pid_text = process_pid.rpartition(":")
                        metadata = tail[-8:]
                        if (
                            not separator
                            or len(process.encode("utf-8")) > 31
                            or any(not character.isprintable() for character in process)
                            or not pid_text.isascii()
                            or not pid_text.isdecimal()
                            or not all(
                                re.fullmatch("[0-9]+", x)
                                for x in tail[:4] + metadata[5:]
                            )
                            or not all(
                                re.fullmatch("[0-9a-fA-F]+", x)
                                for x in metadata[:5]
                            )
                        ):
                            raise ValueError("invalid kernel socket metadata")
                    endpoint_ports = []
                    for endpoint in parts[3:5]:
                        address, sep, number = endpoint.rpartition(".")
                        if not sep or not (
                            number == "*" or re.fullmatch("[0-9]+", number)
                        ):
                            raise ValueError("invalid kernel endpoint")
                        if address != "*":
                            parsed = ipaddress.ip_address(address)
                            if (
                                parts[0].endswith("4")
                                and parsed.version != 4
                                or parts[0].endswith("6")
                                and parsed.version != 6
                            ):
                                raise ValueError("kernel address family mismatch")
                        if number == "*":
                            if address != "*":
                                raise ValueError("invalid wildcard endpoint")
                            endpoint_ports.append(None)
                        else:
                            number = int(number)
                            if not 1 <= number <= 65535:
                                raise ValueError("invalid kernel port")
                            endpoint_ports.append(number)
                    port = endpoint_ports[0]
                    if (
                        tcp
                        and parts[5] == "LISTEN"
                        and (port is None or endpoint_ports[1] is not None)
                    ):
                        raise ValueError("invalid kernel listener")
                    if port in found and (not tcp or parts[5] == "LISTEN"):
                        found[port].add(int(pid_text) or -1)
        except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
            raise RuntimeError("local port observation unavailable") from exc
        return found

    def _darwin_lsof_pids(self, ports: list[int]) -> dict[int, list[int]]:
        # Scan all network files: never equate lsof's ambiguous no-match exit 1
        # with proof of absence. A quiet machine may conservatively be unavailable.
        try:
            result = subprocess.run(
                [self._darwin_lsof(), "-nP", "-iTCP", "-iUDP", "-FpfPtnT"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
                env={"LC_ALL": "C", "LANG": "C"},
            )
        except (OSError, subprocess.SubprocessError, UnicodeError) as exc:
            raise RuntimeError("local port observation unavailable") from exc
        if result.returncode != 0 or result.stderr or not result.stdout.endswith("\n"):
            raise RuntimeError("local port observation unavailable")
        found = {port: set() for port in ports}
        pid = None
        seen_pids = set()
        seen_descriptors = set()
        record = {}

        def finish():
            if not record:
                return
            if pid is None or not {"f", "t", "P", "n"} <= record.keys():
                raise ValueError("incomplete socket record")
            if record["t"] not in {"IPv4", "IPv6"} or record["P"] not in {"TCP", "UDP"}:
                raise ValueError("invalid socket type")
            if record["P"] == "TCP" and record.get("ST") not in {
                "CLOSED",
                "LISTEN",
                "SYN_SENT",
                "SYN_RCVD",
                "ESTABLISHED",
                "CLOSE_WAIT",
                "FIN_WAIT_1",
                "CLOSING",
                "LAST_ACK",
                "FIN_WAIT_2",
                "TIME_WAIT",
            }:
                raise ValueError("missing or invalid TCP state")
            if record["P"] == "TCP" and not {"QR", "QS"} <= record.keys():
                raise ValueError("incomplete TCP metadata")
            for name in ("QR", "QS"):
                if name in record and not re.fullmatch(r"[0-9]+", record[name]):
                    raise ValueError("invalid queue length")
            if record["P"] == "UDP" and record.keys() & {"ST", "QR", "QS"}:
                # Native lsof 4.91 emits no T fields for UDP, including connected UDP.
                raise ValueError("TCP metadata on UDP socket")
            endpoints = record["n"].split("->")
            if len(endpoints) > 2:
                raise ValueError("invalid endpoint pair")
            parsed_ports = []
            for index, endpoint in enumerate(endpoints):
                pattern = (
                    r"(\*|[0-9.]+):([0-9]+|\*)"
                    if record["t"] == "IPv4"
                    else r"(\*|\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9_.-]+)?\]|[0-9.]+):([0-9]+|\*)"
                )
                match = re.fullmatch(pattern, endpoint)
                if not match:
                    raise ValueError("invalid numeric endpoint")
                address, port_text = match.groups()
                if address != "*":
                    bracketed = address.startswith("[")
                    address = address[1:-1] if bracketed else address
                    parsed = ipaddress.ip_address(address)
                    if (
                        (record["t"] == "IPv4" and parsed.version != 4)
                        or (
                            record["t"] == "IPv6"
                            and bracketed != (parsed.version == 6)
                        )
                    ):
                        raise ValueError("address family mismatch")
                if port_text == "*":
                    if not (
                        record["P"] == "UDP"
                        and index == 0
                        and len(endpoints) == 1
                        and address == "*"
                    ):
                        raise ValueError("unexpected wildcard port")
                    parsed_ports.append(None)
                else:
                    port = int(port_text)
                    if not 1 <= port <= 65535:
                        raise ValueError("invalid port")
                    parsed_ports.append(port)
            if len(endpoints) == 2 and record.get("ST") == "LISTEN":
                raise ValueError("listener has peer endpoint")
            port = parsed_ports[0]
            if port in found and (record["P"] == "UDP" or record["ST"] == "LISTEN"):
                found[port].add(pid)

        try:
            for line in result.stdout.splitlines():
                key, value = line[:1], line[1:]
                if key == "p":
                    finish()
                    if pid is not None and not record:
                        raise ValueError("empty process record")
                    record = {}
                    if not value.isascii() or not value.isdecimal() or int(value) < 1:
                        raise ValueError("invalid PID")
                    pid = int(value)
                    if pid in seen_pids:
                        raise ValueError("duplicate process block")
                    seen_pids.add(pid)
                    seen_descriptors = set()
                elif key == "f":
                    finish()
                    if pid is None or not value.isascii() or not value.isdecimal():
                        raise ValueError("invalid descriptor")
                    if int(value) in seen_descriptors:
                        raise ValueError("duplicate descriptor")
                    seen_descriptors.add(int(value))
                    record = {"f": value}
                elif key == "T":
                    name, sep, value = value.partition("=")
                    if (
                        not record
                        or name not in {"ST", "QR", "QS"}
                        or not sep
                        or not value
                        or name in record
                    ):
                        raise ValueError("invalid TCP metadata")
                    record[name] = value
                elif key in {"t", "P", "n"} and record and key not in record and value:
                    record[key] = value
                else:
                    raise ValueError("malformed lsof field")
            finish()
            if not record:
                raise ValueError("empty lsof result")
        except ValueError as exc:
            raise RuntimeError("local port observation unavailable") from exc
        return {port: sorted(pids) for port, pids in found.items()}

    @staticmethod
    def _native_lines(
        result: subprocess.CompletedProcess, *, allow_crlf: bool
    ) -> list[str]:
        if (
            not isinstance(result.stdout, bytes)
            or not isinstance(result.stderr, bytes)
            or result.returncode != 0
            or result.stderr
        ):
            raise RuntimeError("local port observation unavailable")
        try:
            output = result.stdout.decode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise RuntimeError("local port observation unavailable") from exc
        if not output:
            return []
        carriage_return = chr(13)
        line_feed = "\n"
        if any(
            character.isspace()
            and character not in {" ", line_feed, carriage_return}
            for character in output
        ):
            raise RuntimeError("local port observation unavailable")
        if carriage_return in output:
            separator = carriage_return + line_feed
            remainder = output.replace(separator, "")
            if (
                not allow_crlf
                or not output.endswith(separator)
                or carriage_return in remainder
                or line_feed in remainder
            ):
                raise RuntimeError("local port observation unavailable")
            return output[: -len(separator)].split(separator)
        if not output.endswith(line_feed):
            raise RuntimeError("local port observation unavailable")
        return output[:-1].split(line_feed)

    @staticmethod
    def _endpoint_port(
        endpoint: str, *, allow_wildcard_port: bool, allow_zero: bool
    ) -> int | None:
        address, separator, port_text = endpoint.rpartition(":")
        if not separator or not address:
            raise ValueError("invalid endpoint")
        if address.startswith("["):
            if not address.endswith("]"):
                raise ValueError("invalid endpoint")
            address = address[1:-1]
        if address != "*":
            address = address.split("%", 1)[0]
            ipaddress.ip_address(address)
        if port_text == "*":
            if not allow_wildcard_port:
                raise ValueError("invalid endpoint")
            return None
        if not port_text.isascii() or not port_text.isdecimal():
            raise ValueError("invalid endpoint")
        port = int(port_text)
        if not (0 if allow_zero else 1) <= port <= 65535:
            raise ValueError("invalid endpoint")
        return port

    _SS_NAME_MAX_BYTES = 15  # Linux TASK_COMM_LEN - 1
    # Syntactic bound only: ss holds the descriptor number in a signed C int.
    # No descriptor limit of the running kernel is consulted.
    _SS_FD_MAX = 2147483647
    _SS_OWNER_ENTRY = re.compile(
        r'\("([^")]*)",pid=([1-9][0-9]{0,6}),fd=(0|[1-9][0-9]{0,9})\)'
    )
    _LINUX_PID_MAX_PATH = "/proc/sys/kernel/pid_max"
    _LINUX_PID_MAX = re.compile(rb"[1-9][0-9]{0,6}\n")
    _LINUX_PID_MAX_READ = 8  # the longest canonical value and its line feed
    # Sanity range for the evidence itself, never the owner bound. The kernel
    # source keeps pid_max at or above RESERVED_PIDS + 1, and 4 * 1024 * 1024
    # is the largest PID_MAX_LIMIT it defines short of CONFIG_BASE_SMALL with
    # pages above 512 KiB. A kernel reporting anything else is unattested.
    _LINUX_PID_MAX_FLOOR = 301
    _LINUX_PID_MAX_LIMIT = 4194304

    @classmethod
    def _linux_pid_max_evidence(cls) -> bytes:
        """Read the running kernel's `kernel.pid_max` sysctl as raw bytes.

        The value must arrive as one complete read of a regular file whose
        final path component, `pid_max`, is not a symbolic link. O_NOFOLLOW
        refuses a link there and nowhere else: `/proc`, `/proc/sys` and
        `/proc/sys/kernel` are resolved by the kernel as usual, through any
        symbolic link or mount, and are trusted, not verified. Nothing is
        interpreted here.
        """
        descriptor = os.open(cls._LINUX_PID_MAX_PATH, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise OSError("pid_max evidence is not a regular file")
            evidence = os.read(descriptor, cls._LINUX_PID_MAX_READ)
            if os.read(descriptor, 1):
                raise OSError("pid_max evidence is not one complete read")
            return evidence
        finally:
            os.close(descriptor)

    @classmethod
    def _linux_pid_ceiling(cls) -> int:
        """Return the largest PID the running kernel currently allocates.

        No PID limit is universal on Linux: the kernel's compiled
        PID_MAX_LIMIT depends on its word size, page size and
        CONFIG_BASE_SMALL. The kernel keeps `kernel.pid_max` within that limit
        and never allocates a PID equal to or above it, so the ceiling is
        attested by the kernel on every observation and never assumed.
        """
        evidence = cls._linux_pid_max_evidence()
        if (
            type(evidence) is not bytes
            or cls._LINUX_PID_MAX.fullmatch(evidence) is None
        ):
            raise ValueError("invalid pid_max evidence")
        pid_max = int(evidence[:-1].decode("ascii"))
        if not cls._LINUX_PID_MAX_FLOOR <= pid_max <= cls._LINUX_PID_MAX_LIMIT:
            raise ValueError("unattested pid_max evidence")
        return pid_max - 1

    @classmethod
    def _ss_owner_pids(cls, owners: str, pid_ceiling: int) -> list[int]:
        """Parse one complete `ss -p` Process cell into its owner PIDs.

        iproute2 prints exactly `users:(ENTRY[,ENTRY...])` with one
        `("name",pid=N,fd=N)` entry per process descriptor holding the socket.
        The whole cell must match that grammar; nothing is searched for. The
        name is chosen by the process and printed unescaped, so a name that
        contains a double quote is rejected rather than delimited by guesswork.
        A PID above `pid_ceiling`, the largest PID the running kernel attests
        it allocates, is rejected.
        """
        prefix, suffix = "users:(", ")"
        if not owners.startswith(prefix) or not owners.endswith(suffix):
            raise ValueError("invalid ss owner evidence")
        body = owners[len(prefix) : -len(suffix)]
        holders: set[tuple[int, int]] = set()
        position = 0
        while True:
            entry = cls._SS_OWNER_ENTRY.match(body, position)
            if entry is None:
                raise ValueError("invalid ss owner evidence")
            name = entry.group(1)
            holder = (int(entry.group(2)), int(entry.group(3)))
            if (
                len(name.encode("utf-8")) > cls._SS_NAME_MAX_BYTES
                or not name.isprintable()
                or holder[0] > pid_ceiling
                or holder[1] > cls._SS_FD_MAX
                or holder in holders
            ):
                raise ValueError("invalid ss owner evidence")
            holders.add(holder)
            position = entry.end()
            if position == len(body):
                return sorted({pid for pid, _ in holders})
            if body[position] != ",":
                raise ValueError("invalid ss owner evidence")
            position += 1

    def listening_pids(self, ports: list[int]) -> dict[int, list[int]]:
        requested = set(ports)
        found = {port: [] for port in ports}
        if not requested:
            return found
        if sys.platform == "darwin":
            return self._darwin_listening_pids(ports)
        if sys.platform.startswith("linux"):
            try:
                # Attest the ceiling before reading any inventory, including
                # one with no visible owner: without it nothing is clear.
                pid_ceiling = self._linux_pid_ceiling()
                result = subprocess.run(
                    [self._posix_ss(), "-H", "-l", "-t", "-u", "-n", "-p"],
                    check=False,
                    capture_output=True,
                    timeout=5,
                    env={"LC_ALL": "C", "LANG": "C"},
                )
                # kernel.pid_max is writable while ss runs and cannot be read
                # atomically with the inventory, so attest it again as soon as
                # the capture returns and before any of it is interpreted. A
                # ceiling the kernel no longer reports is stale: nothing is
                # judged by it, by the newer value or by the lower of the two.
                if self._linux_pid_ceiling() != pid_ceiling:
                    raise ValueError("pid_max changed during ss inventory capture")
                lines = self._native_lines(result, allow_crlf=False)
                for line in lines:
                    # iproute2 pads every cell of the trailing Process column,
                    # including an empty one, to the widest owner with ASCII
                    # spaces. Drop only that padding so an invisible owner is
                    # an absent column, never an empty owner string.
                    match = re.fullmatch(
                        r"(tcp|udp) +(LISTEN|UNCONN) +([0-9]+) +([0-9]+) +(\S+) +(\S+)(?: +(.*))?",
                        line.rstrip(" "),
                    )
                    if match is None:
                        raise ValueError("malformed ss row")
                    protocol, state, recv_q, send_q, local, peer, owners = match.groups()
                    if (protocol == "tcp") != (state == "LISTEN"):
                        raise ValueError("invalid ss socket state")
                    if not recv_q.isascii() or not send_q.isascii():
                        raise ValueError("invalid ss queue")
                    local_port = self._endpoint_port(
                        local, allow_wildcard_port=False, allow_zero=False
                    )
                    self._endpoint_port(peer, allow_wildcard_port=True, allow_zero=True)
                    if owners is None:
                        pids = [-1]
                    else:
                        pids = self._ss_owner_pids(owners, pid_ceiling)
                    if local_port in requested:
                        found[local_port].extend(pids)
            except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:
                raise RuntimeError("local port observation unavailable") from exc
            return {port: sorted(set(pids)) for port, pids in found.items()}
        if os.name == "nt":
            executable = self._windows_netstat()
            inventories: list[tuple[str, str]] = []
            for protocol in ("tcp", "tcpv6", "udp", "udpv6"):
                try:
                    result = subprocess.run(
                        [executable, "-ano", "-p", protocol],
                        check=False,
                        capture_output=True,
                        timeout=5,
                    )
                    command_lines = self._native_lines(result, allow_crlf=True)
                    normalized = [
                        " ".join(line.strip(" ").split())
                        for line in command_lines
                        if line.strip(" ")
                    ]
                    expected_headers = (
                        {"Proto Local Address Foreign Address State PID"}
                        if protocol.startswith("tcp")
                        else {
                            "Proto Local Address Foreign Address State PID",
                            "Proto Local Address Foreign Address PID",
                        }
                    )
                    if (
                        len(normalized) < 2
                        or normalized[0] != "Active Connections"
                        or normalized[1] not in expected_headers
                    ):
                        raise ValueError("unattested netstat inventory schema")
                    inventories.extend((protocol, line) for line in normalized[2:])
                except (
                    OSError,
                    subprocess.SubprocessError,
                    UnicodeError,
                    ValueError,
                ) as exc:
                    raise RuntimeError("local port observation unavailable") from exc
            windows_states = {
                "CLOSED",
                "LISTENING",
                "SYN_SENT",
                "SYN_RECEIVED",
                "ESTABLISHED",
                "FIN_WAIT_1",
                "FIN_WAIT_2",
                "CLOSE_WAIT",
                "CLOSING",
                "LAST_ACK",
                "TIME_WAIT",
                "DELETE_TCB",
            }
            try:
                for inventory_protocol, line in inventories:
                    parts = line.split()
                    protocol = parts[0].upper() if parts else ""
                    expected_protocol = (
                        "TCP" if inventory_protocol.startswith("tcp") else "UDP"
                    )
                    if protocol != expected_protocol:
                        raise ValueError("netstat protocol inventory mismatch")
                    if protocol == "TCP":
                        if len(parts) != 5 or parts[3].upper() not in windows_states:
                            raise ValueError("malformed netstat TCP row")
                        state = parts[3].upper()
                    elif protocol == "UDP":
                        if len(parts) != 4:
                            raise ValueError("malformed netstat UDP row")
                        state = None
                    else:
                        raise ValueError("unrecognized netstat row")
                    local_port = self._endpoint_port(
                        parts[1], allow_wildcard_port=False, allow_zero=False
                    )
                    if inventory_protocol.endswith("v6") != parts[1].startswith("["):
                        raise ValueError("netstat address-family inventory mismatch")
                    self._endpoint_port(
                        parts[2], allow_wildcard_port=True, allow_zero=True
                    )
                    if not parts[-1].isascii() or not parts[-1].isdecimal():
                        raise ValueError("invalid netstat PID")
                    pid = int(parts[-1]) or -1
                    if local_port in requested and (
                        protocol == "UDP" or state == "LISTENING"
                    ):
                        found[local_port].append(pid)
            except (UnicodeError, ValueError) as exc:
                raise RuntimeError("local port observation unavailable") from exc
        else:
            raise RuntimeError(
                "local port observation unavailable: unsupported platform"
            )
        return {port: sorted(set(pids)) for port, pids in found.items()}


def _canonical_path(value: str | None) -> str | None:
    if value is None:
        return None
    return str(Path(value).expanduser().resolve()).casefold()


def preflight_scope(
    registry: Registry,
    *,
    project_path: str,
    worktree_path: str | None,
    candidate_digest: str,
    ports: list[int],
    port_observer: PortObserver | None = None,
) -> dict:
    if not isinstance(project_path, str) or not project_path.strip():
        raise ValueError("project path must be non-empty")
    if not isinstance(candidate_digest, str) or not re.fullmatch(
        r"[0-9a-fA-F]{64}", candidate_digest
    ):
        raise ValueError("candidate must be a SHA-256 hex digest")
    if not isinstance(ports, list) or any(
        not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
        for port in ports
    ):
        raise ValueError("ports must contain valid port numbers")
    if len(ports) != len(set(ports)):
        raise ValueError("ports must not contain duplicates")
    with registry.verified_snapshot():
        project = _canonical_path(project_path)
        worktree = _canonical_path(worktree_path)
        requested_ports = sorted(set(ports))
        blockers: list[dict] = []
        active = []

        for lease in registry.list_leases():
            if lease["state"] in TERMINAL_STATES:
                continue
            active.append(lease)
            same_project = _canonical_path(lease["project_path"]) == project
            same_worktree = (
                worktree is not None
                and _canonical_path(lease.get("worktree_path")) == worktree
            )
            overlap = sorted(set(requested_ports) & set(lease["declared_ports"]))
            if same_project and lease["candidate_digest"] != candidate_digest:
                blockers.append(
                    {
                        "code": "CANDIDATE_CONFLICT",
                        "lease_id": lease["lease_id"],
                        "message": "An unresolved resource belongs to a different candidate.",
                    }
                )
            elif same_worktree:
                blockers.append(
                    {
                        "code": "WORKTREE_CONFLICT",
                        "lease_id": lease["lease_id"],
                        "message": "The worktree already has an unresolved resource lease.",
                    }
                )
            if overlap:
                blockers.append(
                    {
                        "code": "LEASE_PORT_CONFLICT",
                        "lease_id": lease["lease_id"],
                        "ports": overlap,
                        "message": "A requested port is already declared by an unresolved lease.",
                    }
                )

        observer = port_observer or LocalPortObserver()
        listening = observer.listening_pids(requested_ports)
        if not isinstance(listening, dict) or set(listening) != set(requested_ports):
            raise RuntimeError("local port observation unavailable")
        for port, pids in listening.items():
            if (
                type(port) is not int
                or not isinstance(pids, list)
                or pids != sorted(set(pids))
                or any(type(pid) is not int or (pid != -1 and pid < 1) for pid in pids)
            ):
                raise RuntimeError("local port observation unavailable")
        for port, pids in listening.items():
            if not pids:
                continue
            known_pids = {
                lease["resource_identity"]["pid"]
                for lease in active
                if port in lease["declared_ports"]
            }
            unknown = sorted(pid for pid in pids if pid not in known_pids)
            if unknown:
                blockers.append(
                    {
                        "code": "UNKNOWN_PORT_LISTENER",
                        "port": port,
                        "observed_pids": unknown,
                        "message": "A listener is present without a matching Obveri lease; it was not stopped.",
                    }
                )

        return {
            "allowed": not blockers,
            "scope": {
                "project_path": str(Path(project_path).expanduser().resolve()),
                "worktree_path": str(Path(worktree_path).expanduser().resolve())
                if worktree_path
                else None,
                "candidate_digest": candidate_digest,
                "ports": requested_ports,
            },
            "blockers": blockers,
            "policy": "observe-only; no automatic cleanup capability",
        }
