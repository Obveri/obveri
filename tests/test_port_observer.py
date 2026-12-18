import contextlib
import errno
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from obveri.preflight import LocalPortObserver, preflight_scope
from obveri.registry import Registry

SAMPLE = "p123\nf4\ntIPv4\nPTCP\nn*:9000\nTST=LISTEN\nTQR=0\nTQS=0\nf5\ntIPv6\nPUDP\nn[::1]:9001\n"

# Verbatim `ss -H -l -t -u -n -p` stdout captured on Ubuntu 26.04.1 with
# iproute2 6.19.0 by an unprivileged observer (PID 23) while a root-owned
# process held 127.0.0.1:19000/tcp and 127.0.0.1:19001/udp. ss pads every row
# to the Process column width, so a row whose owner the observer may not read
# ends in ASCII-space padding instead of users:((...)).
LINUX_MIXED_ATTRIBUTION = (
    b"udp UNCONN 0      0      127.0.0.1:19001 0.0.0.0:*                                \n"
    b'udp UNCONN 0      0          [::1]:57561    [::]:* users:(("python3",pid=23,fd=4))\n'
    b'tcp LISTEN 0      1      127.0.0.1:47233 0.0.0.0:* users:(("python3",pid=23,fd=3))\n'
    b"tcp LISTEN 0      1      127.0.0.1:19000 0.0.0.0:*                                \n"
)

# Verbatim rows of `ss -H -l -t -u -n -p` stdout captured on Ubuntu 26.04.1
# with iproute2 6.19.0 by an unprivileged observer (PID 11) beside a root-owned
# listener on 19000/tcp and 19001/udp. Port 31900 is one socket held through
# two descriptors each by the observer and a forked child. The other owners
# renamed themselves with prctl(PR_SET_NAME) to "(sd-pam)", ")lead" (printed
# as an empty name) and the names shown; ss stops a name at the first closing
# parenthesis. Two rows of the same capture whose names contain a double quote
# are asserted separately as rejected evidence.
LINUX_OWNER_SHAPES = (
    b"udp UNCONN 0      0      127.0.0.1:19001 0.0.0.0:* "
    b'                                                                                                         \n'
    b"udp UNCONN 0      0          [::1]:31901    [::]:* "
    b'users:(("python3",pid=11,fd=28))                                                                         \n'
    b"tcp LISTEN 0      1      127.0.0.1:19000 0.0.0.0:* "
    b'                                                                                                         \n'
    b"tcp LISTEN 0      1      127.0.0.1:31900 0.0.0.0:* "
    b'users:(("sharer",pid=22,fd=25),'
    b'("sharer",pid=22,fd=24),'
    b'("python3",pid=11,fd=25),'
    b'("python3",pid=11,fd=24))\n'
    b"tcp LISTEN 0      1      127.0.0.1:31004 0.0.0.0:* "
    b'users:(("(sd-pam",pid=16,fd=14))                                                                         \n'
    b"tcp LISTEN 0      1      127.0.0.1:31005 0.0.0.0:* "
    b'users:(("a,b=c:d/e",pid=17,fd=16))                                                                       \n'
    b"tcp LISTEN 0      1      127.0.0.1:31006 0.0.0.0:* "
    b'users:(("fifteen_bytes_x",pid=18,fd=18))                                                                 \n'
    b"tcp LISTEN 0      1      127.0.0.1:31000 0.0.0.0:* "
    b'users:(("plain",pid=12,fd=6))                                                                            \n'
    b"tcp LISTEN 0      1      127.0.0.1:31001 0.0.0.0:* "
    b'users:(("two words",pid=13,fd=8))                                                                        \n'
    b"tcp LISTEN 0      1      127.0.0.1:31002 0.0.0.0:* "
    b'users:(("pid=7",pid=14,fd=10))                                                                           \n'
    b"tcp LISTEN 0      1      127.0.0.1:31008 0.0.0.0:* "
    b'users:(("",pid=20,fd=22))                                                                                \n'
    b"tcp LISTEN 0      1      127.0.0.1:31009 0.0.0.0:* "
    b'users:(("caf\xc3\xa9",pid=21,fd=24))                                                                            \n'
)

# `/proc/sys/kernel/pid_max` bytes as the kernel prints them. 32768 is the
# kernel's PID_MAX_DEFAULT and the whole PID_MAX_LIMIT of a 32-bit kernel built
# without CONFIG_BASE_SMALL (include/linux/threads.h), so the mocked Linux host
# in these tests allocates PIDs 1 to 32767.
LINUX_PID_MAX = b"32768\n"


class FakePidMaxOs:
    """Stand-in for the `os` calls the kernel.pid_max reader makes."""

    O_RDONLY = 0
    O_NOFOLLOW = 0o400000

    def __init__(self, chunks, mode=stat.S_IFREG | 0o644):
        self.chunks = list(chunks)
        self.mode = mode
        self.opened = []
        self.closed = []

    def open(self, path, flags):
        self.opened.append((path, flags))
        return 7

    def fstat(self, descriptor):
        return types.SimpleNamespace(st_mode=self.mode)

    def read(self, descriptor, size):
        # Like read(2): at most `size` bytes of whatever arrives next.
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if isinstance(chunk, BaseException):
            raise chunk
        if chunk[size:]:
            self.chunks.insert(0, chunk[size:])
        return chunk[:size]

    def close(self, descriptor):
        self.closed.append(descriptor)


class FakeLivePidMaxOs(FakePidMaxOs):
    """A kernel.pid_max whose content and file type can change between opens.

    `content` is what the next open will read, as the chunks successive reads
    return, or an exception instance that the next open raises.
    """

    def __init__(self, content, mode=stat.S_IFREG | 0o644):
        super().__init__([], mode)
        self.content = content

    def open(self, path, flags):
        if isinstance(self.content, BaseException):
            raise self.content
        self.chunks = list(self.content)
        return super().open(path, flags)


class PortObserverTests(unittest.TestCase):
    def project_inventory(self, protocol, rows, columns=None):
        columns = columns or (
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) "
            "rxbytes txbytes rhiwat shiwat pid epid state options gencnt "
            "flags flags1 usecnt rtncnt fltrs"
        )
        header = "Active Internet connections (including servers)\n" + columns + "\n"

        def run(args, **kwargs):
            return subprocess.CompletedProcess(
                args,
                0,
                (header + (rows if args[-1] == protocol else "")).encode("utf-8"),
                b"",
            )

        with (
            mock.patch.object(
                LocalPortObserver, "_darwin_netstat", return_value="/usr/sbin/netstat"
            ),
            mock.patch("obveri.preflight.subprocess.run", side_effect=run),
        ):
            return LocalPortObserver()._darwin_inventory([9000, 9001])

    def occupancy_row(self, protocol, family, pid=123, generation="1234"):
        local = "127.0.0.1.9000" if family == "4" else "::1.9000"
        state = "LISTEN " if protocol == "tcp" else ""
        return f"{protocol}{family} 0 0 {local} *.* {state}0 0 131072 131072 {pid} 0 00000 00000202 {generation} 00000000 00000800 1 0 000000\n"

    def test_versioned_process_pid_inventory_schema_preserves_occupancy(self):
        columns = (
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) "
            "rxbytes txbytes rhiwat shiwat process:pid state options gencnt "
            "flags flags1 usecnt rtncnt fltrs"
        )
        metadata = "00000 00000202 1234 00000000 00000800 1 0 000000"
        for protocol in ("tcp", "udp"):
            state = "LISTEN " if protocol == "tcp" else ""
            row = (
                f"{protocol}4 0 0 127.0.0.1.9000 *.* {state}"
                f"0 0 131072 131072 runner agent:123 {metadata}\n"
            )
            with self.subTest(protocol=protocol):
                self.assertEqual(
                    self.project_inventory(protocol, row, columns),
                    {9000: {123}, 9001: set()},
                )

    def test_versioned_process_pid_inventory_rejects_malformed_evidence(self):
        columns = (
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) "
            "rxbytes txbytes rhiwat shiwat process:pid state options gencnt "
            "flags flags1 usecnt rtncnt fltrs"
        )
        prefix = "tcp4 0 0 127.0.0.1.9000 *.* LISTEN 0 0 131072 131072 "
        metadata = "00000 00000202 1234 00000000 00000800 1 0 000000"
        cases = [
            (columns.replace("process:pid", "owner:pid"), f"{prefix}runner:123 {metadata}\n"),
            (columns, f"{prefix}runner 123 {metadata}\n"),
            (columns, f"{prefix}runner:１２３ {metadata}\n"),
            (columns, f"{prefix}runner{chr(9)}agent:123 {metadata}\n"),
            (columns, f"{prefix}{'é' * 16}:123 {metadata}\n"),
            (columns, f"{prefix}{'x' * 32}:123 {metadata}\n"),
            (columns, f"{prefix}runner:123 ggggg 00000202 1234 00000000 00000800 1 0 000000\n"),
        ]
        for candidate_columns, row in cases:
            with self.subTest(columns=candidate_columns, row=row), self.assertRaises(
                RuntimeError
            ):
                self.project_inventory("tcp", row, candidate_columns)

    def test_kernel_inventory_rejects_non_lf_line_separators(self):
        separators = tuple(
            chr(code)
            for code in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85, 0x2028, 0x2029)
        ) + (chr(13), chr(13) + chr(10))
        for protocol in ("tcp", "udp"):
            row = self.occupancy_row(protocol, "4")
            for separator in separators:
                rows = row.rstrip("\n") + separator + row
                with self.subTest(
                    protocol=protocol,
                    separator=separator.encode("unicode_escape").decode("ascii"),
                ), self.assertRaises(RuntimeError):
                    self.project_inventory(protocol, rows)

    def test_identical_native_rows_preserve_occupancy(self):
        for protocol in ("tcp", "udp"):
            for family in ("4", "6"):
                row = self.occupancy_row(protocol, family)
                with self.subTest(protocol=protocol, family=family):
                    self.assertEqual(
                        self.project_inventory(protocol, row * 2),
                        {9000: {123}, 9001: set()},
                    )

    def test_shared_endpoint_native_rows_preserve_all_owners(self):
        for protocol in ("tcp", "udp"):
            for family in ("4", "6"):
                rows = self.occupancy_row(protocol, family, 123) + self.occupancy_row(
                    protocol, family, 124
                )
                with self.subTest(protocol=protocol, family=family):
                    self.assertEqual(
                        self.project_inventory(protocol, rows),
                        {9000: {123, 124}, 9001: set()},
                    )

    def test_reuseport_projection_allows_distinct_descriptors_same_endpoint(self):
        # Sanitized shape from native SO_REUSEPORT spike: three descriptors,
        # three occupancy rows, one process; gencnt is NOT used as identity.
        for protocol in ("tcp", "udp"):
            for family in ("4", "6"):
                rows = "".join(
                    self.occupancy_row(protocol, family, generation=g)
                    for g in ("1234", "1235", "1236")
                )
                endpoint = "127.0.0.1:9000" if family == "4" else "[::1]:9000"
                metadata = "TST=LISTEN\nTQR=0\nTQS=0\n" if protocol == "tcp" else ""
                output = "p123\n" + "".join(
                    f"f{fd}\ntIPv{family}\nP{protocol.upper()}\nn{endpoint}\n{metadata}"
                    for fd in (3, 4, 5)
                )
                with self.subTest(protocol=protocol, family=family):
                    self.assertEqual(
                        self.project_inventory(protocol, rows),
                        {9000: {123}, 9001: set()},
                    )
                    self.assertEqual(
                        self.darwin_result(output), {9000: [123], 9001: []}
                    )
                    # Repeated generation numbers also do not establish conflict.
                    same_generation = rows.replace("1235", "1234").replace(
                        "1236", "1234"
                    )
                    self.assertEqual(
                        self.project_inventory(protocol, same_generation),
                        {9000: {123}, 9001: set()},
                    )

    def test_empty_valid_native_inventory_has_no_occupancy(self):
        self.assertEqual(self.project_inventory("tcp", ""), {9000: set(), 9001: set()})

    def darwin_result(self, output=SAMPLE, code=0, error=""):
        with (
            mock.patch("sys.platform", "darwin"),
            mock.patch.object(LocalPortObserver, "_darwin_inventory", return_value={}),
            mock.patch.object(
                LocalPortObserver, "_darwin_lsof", return_value="/usr/sbin/lsof"
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], code, output, error),
            ),
        ):
            return LocalPortObserver().listening_pids([9000, 9001])

    def test_duplicate_process_and_descriptor_records_are_rejected(self):
        first = SAMPLE.split("f5\n")[0]
        variants = [first + first, first + first.split("p123\n")[1]]
        for field, replacement in [
            ("PTCP", "PUDP"),
            ("tIPv4", "tIPv6"),
            ("n*:9000", "n*:9001"),
            ("TQR=0", "TQR=1"),
        ]:
            variants.append(
                first + first.split("p123\n")[1].replace(field, replacement)
            )
        for output in variants:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.darwin_result(output)

    def test_protocol_and_endpoint_adversarial_records_rejected(self):
        udp = "p123\nf4\ntIPv4\nPUDP\nn*:9001\n"
        cases = [
            udp + "TST=BOGUS\n",
            udp + "TQR=0\n",
            SAMPLE.replace("n*:9000", "n127.0.0.1:9000->[[127.0.0.1]]:80").replace(
                "TST=LISTEN", "TST=ESTABLISHED"
            ),
        ]
        for endpoint in [
            "[[::1]]:9001",
            "::1:9001",
            "[127.0.0.1]:9001",
            "localhost:9001",
            "999.999.1.1:9001",
            "[::1]:0",
            "[::1]:65536",
            "[::1]:９００１",
            "[::1]:9001->",
            "[::1]:9001->::1:80",
        ]:
            cases.append(SAMPLE.replace("[::1]:9001", endpoint))
        for output in cases:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.darwin_result(output)

    def test_cross_user_inventory_blocks_without_lsof_owner(self):
        header = "Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat pid epid state options gencnt flags flags1 usecnt rtncnt fltrs\n"
        for proto in ["tcp4", "tcp6", "udp4", "udp6"]:
            state = "LISTEN " if proto.startswith("tcp") else ""
            row = f"{proto} 0 0 *.9000 *.* {state}0 0 131072 131072 456 0 00180 00000006 0000000001bd738b 00000000 00000800 1 0 000000\n"
            outputs = {
                p: header + (row if proto.startswith(p) else "") for p in ["tcp", "udp"]
            }

            def run(args, **kwargs):
                if args[0] == "/usr/sbin/netstat":
                    return subprocess.CompletedProcess(
                        args, 0, outputs[args[-1]].encode("utf-8"), b""
                    )
                return subprocess.CompletedProcess(
                    args,
                    0,
                    "p123\nf5\ntIPv6\nPUDP\nn[::1]:9001\n",
                    "",
                )

            with (
                self.subTest(proto=proto),
                mock.patch("sys.platform", "darwin"),
                mock.patch.object(
                    LocalPortObserver,
                    "_darwin_lsof_pids",
                    return_value={9000: []},
                    create=True,
                ),
                mock.patch.object(
                    LocalPortObserver,
                    "_darwin_netstat",
                    return_value="/usr/sbin/netstat",
                    create=True,
                ),
                mock.patch("obveri.preflight.subprocess.run", side_effect=run),
                tempfile.TemporaryDirectory() as td,
            ):
                observer = LocalPortObserver()
                self.assertEqual(observer.listening_pids([9000]), {9000: [-1]})
                with Registry.open(Path(td) / "r.db") as registry:
                    result = preflight_scope(
                        registry,
                        project_path=td,
                        worktree_path=td,
                        candidate_digest="0" * 64,
                        ports=[9000],
                        port_observer=observer,
                    )
                self.assertFalse(result["allowed"])
                self.assertEqual(result["blockers"][0]["code"], "UNKNOWN_PORT_LISTENER")

    def test_kernel_inventory_failures_fail_closed(self):
        header = "Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat pid epid state options gencnt flags flags1 usecnt rtncnt fltrs\n"
        good = (
            header
            + "tcp4 0 0 *.9000 *.* LISTEN 0 0 131072 131072 456 0 00180 00000006 0000000001bd738b 00000000 00000800 1 0 000000\n"
        )
        cases = [
            ("", 0, ""),
            (header, 1, ""),
            (good, 0, "permission denied"),
            (good[:-1], 0, ""),
            (good[:-1] + chr(13), 0, ""),
            (good[:-1] + chr(13) + chr(10), 0, ""),
            (good.replace("LISTEN", "BOGUS"), 0, ""),
            (good.replace("*.9000", "*.0"), 0, ""),
            (good.replace("*.9000", "[::1].9000"), 0, ""),
            (good.replace(" 456 ", " unknown "), 0, ""),
            (good.replace(" 000000\n", "\n"), 0, ""),
            (good.replace("Local Address", "WRONG"), 0, ""),
            (good + "garbage\n", 0, ""),
        ]
        for output, code, error in cases:
            for fail_protocol in ("tcp", "udp"):

                def run(args, **kwargs):
                    return (
                        subprocess.CompletedProcess(
                            args, code, output.encode("utf-8"), error.encode("utf-8")
                        )
                        if args[-1] == fail_protocol
                        else subprocess.CompletedProcess(
                            args, 0, header.encode("utf-8"), b""
                        )
                    )

                with (
                    self.subTest(output=output, protocol=fail_protocol),
                    mock.patch.object(
                        LocalPortObserver,
                        "_darwin_netstat",
                        return_value="/usr/sbin/netstat",
                    ),
                    mock.patch("obveri.preflight.subprocess.run", side_effect=run),
                    self.assertRaises(RuntimeError),
                ):
                    LocalPortObserver()._darwin_inventory([9000])
        for error in [
            FileNotFoundError(),
            PermissionError(),
            subprocess.TimeoutExpired("netstat", 5),
            UnicodeError(),
        ]:
            with (
                self.subTest(error=error),
                mock.patch.object(
                    LocalPortObserver,
                    "_darwin_netstat",
                    return_value="/usr/sbin/netstat",
                ),
                mock.patch("obveri.preflight.subprocess.run", side_effect=error),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver()._darwin_inventory([9000])
        with (
            mock.patch.object(
                LocalPortObserver,
                "_darwin_netstat",
                side_effect=RuntimeError("untrusted"),
            ),
            self.assertRaises(RuntimeError),
        ):
            LocalPortObserver()._darwin_inventory([9000])

    def test_kernel_inventory_invalid_utf8_fails_closed(self):
        invalid_output = (
            b"Active Internet connections (including servers)\n"
            b"Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes "
            b"rhiwat shiwat pid epid state options gencnt flags flags1 usecnt rtncnt fltrs\n"
            b"\xff\n"
        )
        with (
            mock.patch.object(
                LocalPortObserver, "_darwin_netstat", return_value="/usr/sbin/netstat"
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, invalid_output, b""),
            ),
            self.assertRaises(RuntimeError),
        ):
            LocalPortObserver()._darwin_inventory([9000])

    def test_hidden_coowner_and_snapshot_union(self):
        with (
            mock.patch.object(
                LocalPortObserver,
                "_darwin_lsof_pids",
                return_value={9000: [123], 9001: [124]},
            ),
            mock.patch.object(
                LocalPortObserver,
                "_darwin_inventory",
                return_value={9000: {123, 456}, 9001: set()},
            ),
        ):
            self.assertEqual(
                LocalPortObserver()._darwin_listening_pids([9000, 9001]),
                {9000: [-1, 123], 9001: [124]},
            )

    def test_native_inventory_execution_contract_and_valid_fixtures(self):
        header = "Active Internet connections (including servers)\nProto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat pid epid state options gencnt flags flags1 usecnt rtncnt fltrs\n"
        rows = {
            "tcp": "tcp6 0 0 ::1.9000 *.* LISTEN 0 0 131072 131072 123 0 00180 00000006 0000000001bd738b 00000000 00000800 1 0 000000\n",
            "udp": "udp4 0 0 127.0.0.1.9001 *.* 0 52 786896 9216 124 0 00100 00010200 0000000001e7f3e3 00000001 00000800 1 0 000002\n",
        }

        def run(args, **kw):
            self.assertEqual(args[:3], ["/usr/sbin/netstat", "-anlv", "-p"])
            self.assertFalse(kw.get("shell", False))
            self.assertFalse(kw.get("text", False))
            self.assertNotIn("encoding", kw)
            self.assertNotIn("errors", kw)
            self.assertEqual(kw["timeout"], 5)
            self.assertEqual(kw["env"], {"LC_ALL": "C", "LANG": "C"})
            return subprocess.CompletedProcess(
                args, 0, (header + rows[args[-1]]).encode("utf-8"), b""
            )

        with (
            mock.patch.object(
                LocalPortObserver, "_darwin_netstat", return_value="/usr/sbin/netstat"
            ),
            mock.patch("obveri.preflight.subprocess.run", side_effect=run),
        ):
            self.assertEqual(
                LocalPortObserver()._darwin_inventory([9000, 9001, 9002]),
                {9000: {123}, 9001: {124}, 9002: set()},
            )

    def test_darwin_failures_never_return_clear_ports(self):
        cases = [
            ("", 0, ""),
            ("", 1, ""),
            (SAMPLE, 1, ""),
            (SAMPLE, 0, "permission denied"),
            (SAMPLE, 2, "partial output"),
            (SAMPLE[:-1], 0, ""),
            ("p123\n", 0, ""),
            ("f4\ntIPv4\nPTCP\nn*:9000\nTST=LISTEN\n", 0, ""),
            (SAMPLE + "p124\nf6\n", 0, ""),
            (SAMPLE.replace("TST=LISTEN\n", ""), 0, ""),
            (SAMPLE.replace("p123", "p0"), 0, ""),
            (SAMPLE.replace("n*:9000", "n*:99999"), 0, ""),
            (SAMPLE.replace("tIPv4", "tunknown"), 0, ""),
            (SAMPLE + "garbage\n", 0, ""),
        ]
        for output, code, error in cases:
            with (
                self.subTest(output=output, code=code, error=error),
                self.assertRaises(RuntimeError),
            ):
                self.darwin_result(output, code, error)

    def test_darwin_rejects_partial_metadata_and_invalid_peer(self):
        for output in [
            SAMPLE.replace("TQR=0\nTQS=0\n", ""),
            SAMPLE.replace("n*:9000", "n*:9000->garbage"),
            SAMPLE.replace("n*:9000", "n*:9000->127.0.0.1:80->"),
        ]:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.darwin_result(output)

    def test_darwin_rejects_malformed_address_and_state(self):
        for output in [
            SAMPLE.replace("n*:9000", "n999.999.1.1:9000"),
            SAMPLE.replace("TST=LISTEN", "TST=BOGUS"),
            SAMPLE.replace("TQR=0", "TQR=oops"),
        ]:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.darwin_result(output)

    def test_darwin_timeout_and_execution_errors_fail_closed(self):
        for error in [
            FileNotFoundError(),
            PermissionError(),
            subprocess.TimeoutExpired("lsof", 5),
            UnicodeError(),
        ]:
            with (
                self.subTest(error=error),
                mock.patch("sys.platform", "darwin"),
                mock.patch.object(
                    LocalPortObserver, "_darwin_lsof", return_value="/usr/sbin/lsof"
                ),
                mock.patch("obveri.preflight.subprocess.run", side_effect=error),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver().listening_pids([9000])

    def test_darwin_untrusted_executable_fails_closed(self):
        resolvers = [
            LocalPortObserver._darwin_lsof,
            LocalPortObserver._darwin_netstat,
        ]
        for resolver in resolvers:
            for uid, mode in [(501, 0o100755), (0, 0o100777), (0, 0o120755)]:
                info = mock.Mock(st_uid=uid, st_mode=mode)
                with (
                    self.subTest(resolver=resolver.__name__, uid=uid, mode=mode),
                    mock.patch("obveri.preflight.Path.lstat", return_value=info),
                    self.assertRaises(RuntimeError),
                ):
                    resolver()
            with (
                self.subTest(resolver=resolver.__name__, error="missing"),
                mock.patch(
                    "obveri.preflight.Path.lstat", side_effect=FileNotFoundError()
                ),
                self.assertRaises(RuntimeError),
            ):
                resolver()

    def test_darwin_deduplicates_and_ignores_established_tcp(self):
        output = SAMPLE + SAMPLE.replace("p123", "p124").replace(
            "TST=LISTEN", "TST=ESTABLISHED"
        )
        self.assertEqual(self.darwin_result(output), {9000: [123], 9001: [123, 124]})

    def test_darwin_accepts_ipv4_literals_reported_for_dual_stack_ipv6(self):
        # Native macOS 26 lsof labels dual-stack sockets IPv6 while rendering
        # their IPv4 endpoints as unbracketed dotted-decimal literals.
        dual_stack = (
            "p124\nf6\ntIPv6\nPTCP\n"
            "n192.168.64.24:49153->20.85.130.105:443\n"
            "TST=ESTABLISHED\nTQR=0\nTQS=0\n"
        )
        self.assertEqual(
            self.darwin_result(SAMPLE + dual_stack),
            {9000: [123], 9001: [123]},
        )

    def test_linux_parity_including_unknown_pid(self):
        output = b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=123,fd=3))\nudp UNCONN 0 0 [::]:9001 [::]:*\n'
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, b""),
            ) as run,
        ):
            self.assertEqual(
                LocalPortObserver().listening_pids([9000, 9001]),
                {9000: [123], 9001: [-1]},
            )
            self.assertEqual(
                run.call_args.args[0],
                ["/usr/bin/ss", "-H", "-l", "-t", "-u", "-n", "-p"],
            )
            self.assertFalse(run.call_args.kwargs["check"])
            self.assertFalse(run.call_args.kwargs.get("text", False))
            self.assertNotIn("encoding", run.call_args.kwargs)
            self.assertNotIn("errors", run.call_args.kwargs)

    def test_linux_owner_evidence_accepts_native_trailing_space_padding(self):
        output = (
            b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* '
            b'users:(("python3",pid=123,fd=3))   \n'
        )
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, b""),
            ),
        ):
            self.assertEqual(
                LocalPortObserver().listening_pids([9000]), {9000: [123]}
            )

    def test_linux_native_empty_owner_cell_padding_is_unknown_owner(self):
        # Verbatim iproute2 6.19.0 output captured on Ubuntu 26.04.1 as an
        # unprivileged user while another user's listener held port 45999.
        # ss pads every Process cell to the widest owner, so a socket whose
        # owner is not visible ends in ASCII spaces instead of at the peer.
        output = (
            b'udp UNCONN 0      0      127.0.0.1:36748 0.0.0.0:* '
            b'users:(("python3",pid=11,fd=4))\n'
            b'udp UNCONN 0      0          [::1]:41657    [::]:* '
            b'users:(("python3",pid=11,fd=6))\n'
            b"tcp LISTEN 0      1      127.0.0.1:45999 0.0.0.0:* "
            b"                               \n"
            b'tcp LISTEN 0      1      127.0.0.1:55855 0.0.0.0:* '
            b'users:(("python3",pid=11,fd=3))\n'
            b'tcp LISTEN 0      1          [::1]:41329    [::]:* '
            b'users:(("python3",pid=11,fd=5))\n'
        )
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, b""),
            ),
        ):
            self.assertEqual(
                LocalPortObserver().listening_pids(
                    [36748, 41657, 45999, 55855, 41329, 9000]
                ),
                {
                    36748: [11],
                    41657: [11],
                    45999: [-1],
                    55855: [11],
                    41329: [11],
                    9000: [],
                },
            )

    def test_linux_padding_tolerance_keeps_owner_evidence_strict(self):
        prefix = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
        cases = {
            "diagnostic text": b"Cannot open netlink socket   ",
            "unknown field": b'cgroup:(("x",pid=123,fd=3))   ',
            "missing pid": b'users:(("x",fd=3))   ',
            "zero pid": b'users:(("x",pid=0,fd=3))   ',
            "non-decimal pid": b'users:(("x",pid=abc,fd=3))   ',
            "unterminated owner": b'users:(("x",pid=123,fd=3)   ',
            "text after owner": b'users:(("x",pid=123,fd=3)) extra   ',
            "tab padding": b"\t\t",
            "invalid endpoint with padding": None,
            "padding only": None,
        }
        raw = {
            "invalid endpoint with padding": b"tcp LISTEN 0 5 127.0.0.1:x 0.0.0.0:*    \n",
            "padding only": b"      \n",
        }
        for name, owner in cases.items():
            output = raw[name] if owner is None else prefix + owner + b"\n"
            with (
                self.subTest(name=name),
                mock.patch("sys.platform", "linux"),
                mock.patch.object(
                    LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
                ),
                self.linux_pid_max(),
                mock.patch(
                    "obveri.preflight.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, output, b""),
                ),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver().listening_pids([9000])

    def linux_pid_max(self, evidence=LINUX_PID_MAX):
        # Stand in for the running kernel's kernel.pid_max sysctl. An exception
        # instance models a read that fails.
        outcome = (
            {"side_effect": evidence}
            if isinstance(evidence, BaseException)
            else {"return_value": evidence}
        )
        return mock.patch.object(
            LocalPortObserver, "_linux_pid_max_evidence", **outcome
        )

    def linux_result(self, output, ports, error=b"", pid_max=LINUX_PID_MAX):
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(pid_max),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, error),
            ),
        ):
            return LocalPortObserver().listening_pids(ports)

    def test_linux_native_mixed_attribution_blocks_padded_rows_as_unknown(self):
        # Every native row is rendered to one column-aligned width.
        rows = LINUX_MIXED_ATTRIBUTION.split(b"\n")[:-1]
        self.assertEqual([len(row) for row in rows], [82, 82, 82, 82])
        self.assertEqual(
            self.linux_result(
                LINUX_MIXED_ATTRIBUTION, [19000, 19001, 47233, 57561, 9002]
            ),
            {19000: [-1], 19001: [-1], 47233: [23], 57561: [23], 9002: []},
        )
        # Hosted-runner shape: only the observer's own port is requested while
        # unattributable system listeners share the inventory.
        self.assertEqual(
            self.linux_result(LINUX_MIXED_ATTRIBUTION, [47233]), {47233: [23]}
        )

    def test_linux_padded_unattributed_listener_blocks_admission(self):
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess(
                    [], 0, LINUX_MIXED_ATTRIBUTION, b""
                ),
            ),
            tempfile.TemporaryDirectory() as td,
        ):
            with Registry.open(Path(td) / "r.db") as registry:
                result = preflight_scope(
                    registry,
                    project_path=td,
                    worktree_path=td,
                    candidate_digest="0" * 64,
                    ports=[19000],
                    port_observer=LocalPortObserver(),
                )
        self.assertFalse(result["allowed"])
        self.assertEqual(
            [(b["code"], b["port"], b["observed_pids"]) for b in result["blockers"]],
            [("UNKNOWN_PORT_LISTENER", 19000, [-1])],
        )

    def test_linux_native_endpoint_shapes_without_owner_column(self):
        # Verbatim rows from the same host with no attributable socket: ss
        # omits the Process column entirely, so there is no trailing padding.
        output = (
            b"udp UNCONN 0      0            0.0.0.0:22001 0.0.0.0:*\n"
            b"udp UNCONN 0      0      127.0.0.53%lo:22002 0.0.0.0:*\n"
            b"udp UNCONN 0      0       0.0.0.0%eth0:22007 0.0.0.0:*\n"
            b"udp UNCONN 0      0               [::]:22003    [::]:*\n"
            b"udp UNCONN 0      0                  *:22004       *:*\n"
            b"udp UNCONN 0      0              [::1]:22006    [::]:*\n"
            b"tcp LISTEN 0      1            0.0.0.0:21001 0.0.0.0:*\n"
            b"tcp LISTEN 0      1      127.0.0.53%lo:21002 0.0.0.0:*\n"
            b"tcp LISTEN 0      1                  *:21004       *:*\n"
        )
        ports = [22001, 22002, 22007, 22003, 22004, 22006, 21001, 21002, 21004]
        self.assertEqual(
            self.linux_result(output, ports + [9002]),
            {**{port: [-1] for port in ports}, 9002: []},
        )

    def test_linux_device_scoped_ipv6_endpoints_remain_unavailable(self):
        # Verbatim native rows for device-bound dual-stack/IPv6 wildcard
        # sockets. This %ifname-outside-brackets rendering is not in the
        # accepted grammar: it must surface as unavailable, never as free.
        for row in (
            b"udp UNCONN 0      0               *%lo:22005       *:*\n",
            b"tcp LISTEN 0      1          [::]%eth0:21008    [::]:*\n",
        ):
            with self.subTest(row=row), self.assertRaises(RuntimeError):
                self.linux_result(row, [22005, 21008, 9000])

    def test_linux_owner_column_padding_does_not_admit_malformed_evidence(self):
        row = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:*"
        owner = b' users:(("x",pid=123,fd=3))'
        self.assertEqual(self.linux_result(row + b"   \n", [9000]), {9000: [-1]})
        cases = [
            row + b"   garbage\n",
            row + b"   uid:1000 ino:5 sk:1\n",
            row + owner + b" cgroup:/x\n",
            row + b' users:(("x",fd=3))   \n',
            row + b" users:(())   \n",
            row + b' users:(("x",pid=0,fd=3))   \n',
            row + b' users:(("x",pid=-5,fd=3))\n',
            row + ' users:(("x",pid=１２３,fd=3))\n'.encode("utf-8"),
            row + b"\t\n",
            row + " \n".encode("utf-8"),
            row + b"   ",
            row + b"   \r\n",
            row + b"   \n\n",
            b"   \n",
            b" " + row + b"\n",
            row.replace(b"LISTEN", b"UNCONN") + b"   \n",
            row.replace(b":9000", b":0") + b"   \n",
            row.replace(b":9000", b":65536") + b"   \n",
            row.replace(b"127.0.0.1", b"localhost") + b"   \n",
            row.replace(b" 0.0.0.0:*", b"") + b"   \n",
        ]
        for output in cases:
            with self.subTest(output=output), self.assertRaises(RuntimeError):
                self.linux_result(output, [9000])
        with self.assertRaises(RuntimeError):
            self.linux_result(row + b"   \n", [9000], error=b"ss: diagnostic\n")

    def test_linux_native_multi_owner_and_process_name_shapes(self):
        rows = LINUX_OWNER_SHAPES.split(b"\n")[:-1]
        self.assertEqual({len(row.decode("utf-8")) for row in rows}, {156})
        self.assertEqual(
            self.linux_result(
                LINUX_OWNER_SHAPES,
                [
                    19000,
                    19001,
                    31000,
                    31001,
                    31002,
                    31004,
                    31005,
                    31006,
                    31008,
                    31009,
                    31900,
                    31901,
                    9002,
                ],
            ),
            {
                19000: [-1],
                19001: [-1],
                31000: [12],
                31001: [13],
                # The owner is named "pid=7"; only the real pid field counts.
                31002: [14],
                31004: [16],
                31005: [17],
                31006: [18],
                31008: [20],
                31009: [21],
                # Four entries, two processes.
                31900: [11, 22],
                31901: [11],
                9002: [],
            },
        )

    def test_linux_owner_evidence_rejects_concatenated_outer_groups(self):
        output = (
            b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
            b'users:(("x",pid=123,fd=3))users:(("y",pid=456,fd=4))\n'
        )
        with self.assertRaises(RuntimeError):
            self.linux_result(output, [9000])

    def assert_linux_owner_cells_rejected(self, cells):
        row = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
        # Control: the same row with a well-formed cell is accepted, so each
        # rejection below is caused by the cell alone.
        self.assertEqual(
            self.linux_result(row + b'users:(("x",pid=123,fd=3))\n', [9000]),
            {9000: [123]},
        )
        for cell in cells:
            with self.subTest(cell=cell), self.assertRaises(RuntimeError):
                self.linux_result(row + cell + b"\n", [9000])

    def test_linux_owner_evidence_rejects_text_around_pid(self):
        self.assert_linux_owner_cells_rejected(
            [
                b"users:((garbage pid=123 garbage))",
                b"users:((pid=123))",
                b'users:(("x",xpid=123,fd=3))',
                b'users:(("x", pid=123,fd=3))',
                b'users:(("x",pid=123 ,fd=3))',
                b'users:(( "x",pid=123,fd=3))',
                b'users:(("x",pid=123,fd=3 ))',
                b'users:(("x",pid=123,fd=3)garbage)',
                b'users:(garbage("x",pid=123,fd=3))',
            ]
        )

    def test_linux_owner_evidence_rejects_unknown_and_misplaced_fields(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,uid=0,fd=3))',
                b'users:(("x",pid=123,tid=124,fd=3))',
                b'users:(("x",pid=123,proc_ctx=unconfined,fd=3))',
                b'users:(("x",pid=123,fd=3,sock_ctx=unconfined))',
                b'users:(("x",fd=3,pid=123))',
                b'users:((pid=123,"x",fd=3))',
                b'users:((pid=123,fd=3,"x"))',
                b'users:(("x",PID=123,fd=3))',
                b'users:(("x",pid:123,fd:3))',
            ]
        )

    def test_linux_owner_evidence_rejects_duplicate_and_missing_fields(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,pid=456,fd=3))',
                b'users:(("x",pid=123,fd=3,fd=4))',
                b'users:(("x","y",pid=123,fd=3))',
                b'users:(("x",pid=123,fd=3,pid=123))',
                b'users:(("x",pid=123))',
                b'users:(("x",pid=123,))',
                b'users:(("x",pid=123,fd=))',
                b'users:(("x",pid=,fd=3))',
                b"users:((pid=123,fd=3))",
                b"users:((,pid=123,fd=3))",
                b'users:(("x"))',
                b"users:()",
                b"users:",
            ]
        )

    def test_linux_owner_evidence_rejects_non_decimal_numbers(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=12a,fd=3))',
                b'users:(("x",pid=1e3,fd=3))',
                b'users:(("x",pid=1.5,fd=3))',
                b'users:(("x",pid=0x7b,fd=3))',
                b'users:(("x",pid=+123,fd=3))',
                b'users:(("x",pid=-123,fd=3))',
                b'users:(("x",pid=12 3,fd=3))',
                b'users:(("x",pid=1_000,fd=3))',
                'users:(("x",pid=١٢٣,fd=3))'.encode("utf-8"),
                b'users:(("x",pid=123,fd=3x))',
                b'users:(("x",pid=123,fd=abc))',
                b'users:(("x",pid=123,fd=-1))',
                b'users:(("x",pid=123,fd=+3))',
                'users:(("x",pid=123,fd=３))'.encode("utf-8"),
            ]
        )

    def test_linux_owner_evidence_rejects_unbalanced_delimiters(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,fd=3)))',
                b'users:((("x",pid=123,fd=3))',
                b'users:((("x",pid=123,fd=3)))',
                b'users:("x",pid=123,fd=3))',
                b'users:("x",pid=123,fd=3)',
                b'users:(("x,pid=123,fd=3))',
                b'users:((x",pid=123,fd=3))',
                b"users:((x,pid=123,fd=3))",
                b"users:(('x',pid=123,fd=3))",
                b'users:[("x",pid=123,fd=3)]',
                b'users:(("x",pid=123,fd=3),)',
                b'users:(,("x",pid=123,fd=3))',
                b'users:(("x",pid=123,fd=3)("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3),,("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3);("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3), ("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3),("y",pid=456,fd=4)',
            ]
        )

    def test_linux_owner_evidence_rejects_trailing_and_leading_garbage(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,fd=3))))',
                b'users:(("x",pid=123,fd=3)) users:(("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3)),users:(("y",pid=456,fd=4))',
                b'users:(("x",pid=123,fd=3)) cgroup:(/x))',
                b'users:(("x",pid=123,fd=3))#))',
                b'users:(("x",pid=123,fd=3))garbage',
                b'users:(("x",pid=123,fd=3)) uid:1000',
                b'xusers:(("x",pid=123,fd=3))',
                b'users:users:(("x",pid=123,fd=3))',
                b'Users:(("x",pid=123,fd=3))',
                b'uid:1000 users:(("x",pid=123,fd=3))',
            ]
        )

    def test_linux_native_process_name_with_double_quote_is_unavailable(self):
        # Verbatim iproute2 6.19.0 Process cells for two unprivileged processes
        # that renamed themselves with prctl(PR_SET_NAME). ss prints the name
        # unescaped, so the second cell carries a forged `pid=1` in front of
        # the real owner (PID 19). A name containing a double quote cannot be
        # delimited with certainty and must never contribute a PID.
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("q"uote",pid=15,fd=12))',
                b'users:(("x",pid=1,fd=3",pid=19,fd=20))',
                b'users:(("x",pid=123,fd=3),("x",pid=1,fd=3",pid=19,fd=20))',
            ]
        )

    def linux_owner_cell_pids(self, cell):
        row = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
        return self.linux_result(row + cell + b"\n", [9000])[9000]

    def test_linux_owner_evidence_rejects_non_canonical_or_out_of_range_pid(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=0123,fd=3))',
                b'users:(("x",pid=32768,fd=3))',
                b'users:(("x",pid=4194304,fd=3))',
                b'users:(("x",pid=4194305,fd=3))',
                b'users:(("x",pid=2147483648,fd=3))',
                b'users:(("x",pid=99999999999999999999,fd=3))',
            ]
        )
        # The mocked kernel attests pid_max 32768: PIDs 1 to 32767 exist.
        self.assertEqual(
            self.linux_owner_cell_pids(b'users:(("x",pid=32767,fd=3))'), [32767]
        )
        self.assertEqual(self.linux_owner_cell_pids(b'users:(("x",pid=1,fd=3))'), [1])

    def test_linux_owner_pid_is_bound_to_attested_kernel_pid_max(self):
        # kernel.pid_max is one greater than the largest PID the running
        # kernel allocates, and the most it can be set to depends on how that
        # kernel was built: 32768 on a 32-bit kernel and 4194304 on a 64-bit
        # one without CONFIG_BASE_SMALL. 99999 is the value read on the
        # Ubuntu 26.04.1 verification host. 301 is the kernel's lowest setting.
        row = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
        for pid_max in (301, 4096, 32768, 99999, 4194304):
            evidence = b"%d\n" % pid_max
            with self.subTest(pid_max=pid_max, pid="largest allocatable"):
                self.assertEqual(
                    self.linux_result(
                        row + b'users:(("x",pid=%d,fd=3))\n' % (pid_max - 1),
                        [9000],
                        pid_max=evidence,
                    ),
                    {9000: [pid_max - 1]},
                )
            for cell in (
                b'users:(("x",pid=%d,fd=3))' % pid_max,
                b'users:(("x",pid=%d,fd=3))' % (pid_max + 1),
                b'users:(("x",pid=1,fd=3),("y",pid=%d,fd=4))' % pid_max,
                b'users:(("y",pid=%d,fd=4),("x",pid=1,fd=3))' % pid_max,
            ):
                with (
                    self.subTest(pid_max=pid_max, cell=cell),
                    self.assertRaises(RuntimeError),
                ):
                    self.linux_result(row + cell + b"\n", [9000], pid_max=evidence)
        # A row for a port that was not requested is still evidence.
        with self.assertRaises(RuntimeError):
            self.linux_result(
                row + b'users:(("x",pid=32768,fd=3))\n', [9001], pid_max=b"32768\n"
            )

    def test_linux_pid_max_outside_kernel_source_range_is_unavailable(self):
        # The kernel never sets pid_max below RESERVED_PIDS + 1 = 301, and
        # 4194304 is the largest PID_MAX_LIMIT it defines short of
        # CONFIG_BASE_SMALL with pages above 512 KiB. A canonical value outside
        # that range is not evidence this adapter can vouch for, so it never
        # widens the owner bound beyond what the fixed grammar already allowed.
        for pid_max in (
            1,
            2,
            124,
            300,
            4194305,
            8388608,
            9999999,
            10000000,
            1073741824,
            2147483647,
        ):
            self.assert_linux_pid_max_evidence_unavailable(b"%d\n" % pid_max)
        row = b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* "
        for pid_max, pid in ((8388608, 4194304), (2147483647, 123), (300, 123)):
            with (
                self.subTest(pid_max=pid_max, pid=pid),
                self.assertRaises(RuntimeError),
            ):
                self.linux_result(
                    row + b'users:(("x",pid=%d,fd=3))\n' % pid,
                    [9000],
                    pid_max=b"%d\n" % pid_max,
                )

    LINUX_CEILING_INVENTORIES = {
        "attributed listener": (
            b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=123,fd=3))\n',
            {9000: [123]},
        ),
        "owner-invisible listener": (
            b"tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:*    \n",
            {9000: [-1]},
        ),
        "listener on another port": (
            b'tcp LISTEN 0 5 127.0.0.1:9001 0.0.0.0:* users:(("x",pid=123,fd=3))\n',
            {9000: []},
        ),
        "empty inventory": (b"", {9000: []}),
    }

    def assert_linux_pid_max_evidence_unavailable(self, evidence):
        for name, (output, _) in self.LINUX_CEILING_INVENTORIES.items():
            with (
                self.subTest(evidence=evidence, inventory=name),
                self.assertRaisesRegex(
                    RuntimeError, "^local port observation unavailable$"
                ),
            ):
                self.linux_result(output, [9000], pid_max=evidence)

    def test_linux_malformed_pid_max_evidence_makes_observation_unavailable(self):
        # Control: each inventory is valid, and is clear where shown, when the
        # kernel.pid_max evidence is canonical.
        for name, (output, expected) in self.LINUX_CEILING_INVENTORIES.items():
            for evidence in (b"301\n", b"32768\n", b"99999\n", b"4194304\n"):
                with self.subTest(evidence=evidence, inventory=name):
                    self.assertEqual(
                        self.linux_result(output, [9000], pid_max=evidence), expected
                    )
        for evidence in (
            b"",
            b"\n",
            b"32768",
            b"32768\n\n",
            b"\n32768\n",
            b"32768\r\n",
            b"32768\r",
            b" 32768\n",
            b"32768 \n",
            b"32768\t\n",
            b"32 768\n",
            b"0\n",
            b"00\n",
            b"032768\n",
            b"-1\n",
            b"-32768\n",
            b"+32768\n",
            b"0x8000\n",
            b"8000h\n",
            b"32768.0\n",
            b"3e4\n",
            b"32_768\n",
            b"32,768\n",
            b"32768\n4194304\n",
            b"32768\x00",
            b"32768\x00\n",
            b"\x0032768\n",
            b"2147483648\n",
            b"4294967296\n",
            b"99999999999\n",
            b"99999999999999999999\n",
            b"9" * 5000 + b"\n",
            b"pid_max = 32768\n",
            b"kernel.pid_max = 32768\n",
            b"unlimited\n",
            b"max\n",
            "３２７６８\n".encode("utf-8"),
            "٣٢٧٦٨\n".encode("utf-8"),
            b"\xff\xfe3\x002\x00\n",
            "32768\n",
            bytearray(b"32768\n"),
            32768,
            32768.0,
            True,
            None,
            [b"32768\n"],
        ):
            self.assert_linux_pid_max_evidence_unavailable(evidence)

    def test_linux_unreadable_pid_max_evidence_makes_observation_unavailable(self):
        for failure in (
            FileNotFoundError(errno.ENOENT, "No such file or directory"),
            PermissionError(errno.EACCES, "Permission denied"),
            IsADirectoryError(errno.EISDIR, "Is a directory"),
            OSError(errno.ELOOP, "Too many levels of symbolic links"),
            OSError(errno.EIO, "Input/output error"),
            OSError("pid_max evidence is not a regular file"),
            ValueError("embedded null byte"),
        ):
            self.assert_linux_pid_max_evidence_unavailable(failure)

    def test_linux_unattested_pid_ceiling_never_admits_a_scope(self):
        # Without the ceiling the same empty inventory must not read as clear.
        def admit(evidence):
            with (
                mock.patch("sys.platform", "linux"),
                mock.patch.object(
                    LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
                ),
                self.linux_pid_max(evidence),
                mock.patch(
                    "obveri.preflight.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, b"", b""),
                ),
                tempfile.TemporaryDirectory() as td,
            ):
                with Registry.open(Path(td) / "r.db") as registry:
                    return preflight_scope(
                        registry,
                        project_path=td,
                        worktree_path=td,
                        candidate_digest="0" * 64,
                        ports=[9000],
                        port_observer=LocalPortObserver(),
                    )

        self.assertTrue(admit(b"32768\n")["allowed"])
        for evidence in (
            b"",
            b"32768",
            b"0\n",
            FileNotFoundError(errno.ENOENT, "No such file or directory"),
        ):
            with self.subTest(evidence=evidence), self.assertRaises(RuntimeError):
                admit(evidence)

    def test_linux_pid_max_is_attested_again_for_every_observation(self):
        # kernel.pid_max is writable at runtime, so a ceiling is never reused.
        output = (
            b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=40000,fd=3))\n'
        )
        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            self.linux_pid_max(b"99999\n") as pid_max,
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, b""),
            ),
        ):
            observer = LocalPortObserver()
            self.assertEqual(observer.listening_pids([9000]), {9000: [40000]})
            pid_max.return_value = b"32768\n"
            with self.assertRaises(RuntimeError):
                observer.listening_pids([9000])
            with self.assertRaises(RuntimeError):
                LocalPortObserver().listening_pids([9000])
            pid_max.return_value = b"99999\n"
            self.assertEqual(observer.listening_pids([9000]), {9000: [40000]})
            # Four observations, each attesting the value before and after ss.
            self.assertEqual(pid_max.call_count, 8)

    UNAVAILABLE = "^local port observation unavailable$"

    @contextlib.contextmanager
    def linux_host(self, output, *, before, after, events=None):
        """A Linux host whose kernel.pid_max changes inside the `ss` call.

        The evidence is `before` until `ss` is running and `after` from then
        on, so the change falls inside one observation and never between two.
        An exception instance as evidence models a read that fails. As
        `output`, an exception models an `ss` that could not be run to
        completion and a CompletedProcess is returned as it is.
        """
        events = [] if events is None else events
        kernel = {"pid_max": before}

        def read_pid_max():
            events.append("pid_max")
            if isinstance(kernel["pid_max"], BaseException):
                raise kernel["pid_max"]
            return kernel["pid_max"]

        def run_ss(args, **kwargs):
            events.append("ss")
            kernel["pid_max"] = after
            if isinstance(output, BaseException):
                raise output
            if isinstance(output, subprocess.CompletedProcess):
                return output
            return subprocess.CompletedProcess(args, 0, output, b"")

        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            mock.patch.object(
                LocalPortObserver, "_linux_pid_max_evidence", side_effect=read_pid_max
            ),
            mock.patch("obveri.preflight.subprocess.run", side_effect=run_ss),
        ):
            yield

    def linux_capture(self, output, ports, **kernel):
        with self.linux_host(output, **kernel):
            return LocalPortObserver().listening_pids(ports)

    def test_linux_pid_max_lowered_during_ss_capture_is_not_a_stale_ceiling(self):
        # kernel.pid_max is writable while `ss` runs. PID 40000 is allocatable
        # under the 99999 read before the capture and is not under the 32768
        # the kernel reports once the capture has run, so the earlier value is
        # no longer evidence for this inventory.
        output = (
            b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=40000,fd=3))\n'
        )
        # Control: the same inventory under one unchanged value on both sides.
        self.assertEqual(
            self.linux_capture(output, [9000], before=b"99999\n", after=b"99999\n"),
            {9000: [40000]},
        )
        with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
            self.linux_capture(output, [9000], before=b"32768\n", after=b"32768\n")
        with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
            self.linux_capture(output, [9000], before=b"99999\n", after=b"32768\n")
        # Raised instead: the owner is above the value read before the capture
        # and is not admitted by the higher value that follows it either.
        with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
            self.linux_capture(output, [9000], before=b"32768\n", after=b"99999\n")

    LINUX_PID_MAX_CHANGES = (
        (b"99999\n", b"32768\n"),
        (b"32768\n", b"301\n"),
        (b"4194304\n", b"301\n"),
        (b"4194304\n", b"4194303\n"),
        (b"302\n", b"301\n"),
    )

    def test_linux_pid_max_change_during_ss_capture_makes_observation_unavailable(self):
        # PID 123 is allocatable under every value used here, so each
        # inventory is valid under the earlier value alone and under the later
        # value alone. Two different answers from the kernel around one
        # capture are still not one ceiling, whichever way the value moved.
        for high, low in self.LINUX_PID_MAX_CHANGES:
            for name, (output, expected) in self.LINUX_CEILING_INVENTORIES.items():
                for before, after in ((high, low), (low, high)):
                    direction = "lowered" if before == high else "raised"
                    with self.subTest(
                        direction, before=before, after=after, inventory=name
                    ):
                        self.assertEqual(
                            self.linux_capture(
                                output, [9000], before=before, after=before
                            ),
                            expected,
                        )
                        with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
                            self.linux_capture(
                                output, [9000], before=before, after=after
                            )

    LINUX_PID_MAX_UNUSABLE = (
        b"",
        b"\n",
        b"32768",
        b"32768\n\n",
        b" 32768\n",
        b"32768 \n",
        b"32768\r\n",
        b"032768\n",
        b"0\n",
        b"-1\n",
        b"0x8000\n",
        b"32768\x00",
        b"300\n",
        b"4194305\n",
        b"99999999999\n",
        "32768\n",
        bytearray(b"32768\n"),
        32768,
        None,
        FileNotFoundError(errno.ENOENT, "No such file or directory"),
        PermissionError(errno.EACCES, "Permission denied"),
        IsADirectoryError(errno.EISDIR, "Is a directory"),
        OSError(errno.ELOOP, "Too many levels of symbolic links"),
        OSError(errno.EIO, "Input/output error"),
        OSError("pid_max evidence is not a regular file"),
        OSError("pid_max evidence is not one complete read"),
        ValueError("embedded null byte"),
    )

    def test_linux_pid_max_evidence_lost_during_ss_capture_is_unavailable(self):
        # The value read before the capture is canonical and every inventory
        # is valid under it. What the kernel offers once the capture has run is
        # malformed, out of range or unreadable, so nothing confirms the
        # earlier value and it is not used.
        for evidence in self.LINUX_PID_MAX_UNUSABLE:
            for name, (output, _) in self.LINUX_CEILING_INVENTORIES.items():
                with (
                    self.subTest(after=evidence, inventory=name),
                    self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE),
                ):
                    self.linux_capture(
                        output, [9000], before=LINUX_PID_MAX, after=evidence
                    )

    def test_linux_pid_max_evidence_gained_during_ss_capture_is_unavailable(self):
        # The mirror image: canonical evidence that only appears once ss is
        # running does not repair a capture that began without a ceiling. The
        # inventory is not even captured.
        for evidence in self.LINUX_PID_MAX_UNUSABLE:
            for name, (output, _) in self.LINUX_CEILING_INVENTORIES.items():
                events = []
                with self.subTest(before=evidence, inventory=name):
                    with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
                        self.linux_capture(
                            output,
                            [9000],
                            before=evidence,
                            after=LINUX_PID_MAX,
                            events=events,
                        )
                    self.assertEqual(events, ["pid_max"])

    def test_linux_pid_max_is_attested_on_both_sides_of_each_ss_capture(self):
        # One fresh read immediately before ss and one after it has returned,
        # for every inventory, including one with no owner to bound.
        for name, (output, expected) in self.LINUX_CEILING_INVENTORIES.items():
            events = []
            with self.subTest(inventory=name):
                self.assertEqual(
                    self.linux_capture(
                        output,
                        [9000],
                        before=LINUX_PID_MAX,
                        after=LINUX_PID_MAX,
                        events=events,
                    ),
                    expected,
                )
                self.assertEqual(events, ["pid_max", "ss", "pid_max"])

    def test_linux_ss_failure_is_never_cleared_by_pid_max_evidence(self):
        # Port 9000 is in none of these captures. If a failed, partial or
        # undecodable capture were read as an inventory once the second
        # pid_max read succeeded, port 9000 would be reported as free.
        valid = (
            b'tcp LISTEN 0 5 127.0.0.1:9001 0.0.0.0:* users:(("x",pid=123,fd=3))\n'
        )
        completed = subprocess.CompletedProcess
        failures = {
            "timeout": subprocess.TimeoutExpired(["/usr/bin/ss"], 5),
            "subprocess error": subprocess.SubprocessError("ss"),
            "not executable": PermissionError(errno.EACCES, "Permission denied"),
            "executable vanished": FileNotFoundError(errno.ENOENT, "No such file"),
            "nonzero exit without rows": completed([], 1, b"", b""),
            "nonzero exit with valid rows": completed([], 1, valid, b""),
            "killed by a signal": completed([], -9, b"", b""),
            "diagnostic without rows": completed([], 0, b"", b"Cannot open netlink\n"),
            "diagnostic with valid rows": completed([], 0, valid, b"warning\n"),
            "text instead of bytes": completed([], 0, "", ""),
            "no captured stdout": completed([], 0, None, b""),
            "invalid utf-8": completed([], 0, b"\xff\n", b""),
            "row cut short": completed([], 0, valid[:-1], b""),
            "malformed row": completed([], 0, b"tcp LISTEN 0 5 127.0.0.1:9001\n", b""),
        }
        evidence_after = {
            "unchanged": LINUX_PID_MAX,
            "lowered": b"301\n",
            "raised": b"99999\n",
            "malformed": b"",
            "unreadable": OSError(errno.EIO, "Input/output error"),
        }
        # Control: with a completed capture and unchanged evidence the same
        # row is an inventory, and port 9000 is free.
        self.assertEqual(
            self.linux_capture(
                valid, [9000, 9001], before=LINUX_PID_MAX, after=LINUX_PID_MAX
            ),
            {9000: [], 9001: [123]},
        )
        for failure, output in failures.items():
            for change, after in evidence_after.items():
                with (
                    self.subTest(ss=failure, pid_max=change),
                    self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE),
                ):
                    self.linux_capture(
                        output, [9000, 9001], before=LINUX_PID_MAX, after=after
                    )

    def test_linux_pid_max_change_during_ss_capture_never_admits_a_scope(self):
        # An empty inventory holds no owner PID to bound. A scope is still not
        # admitted on it unless one ceiling was attested around the capture.
        def admit(before, after):
            with (
                self.linux_host(b"", before=before, after=after),
                tempfile.TemporaryDirectory() as td,
            ):
                with Registry.open(Path(td) / "r.db") as registry:
                    return preflight_scope(
                        registry,
                        project_path=td,
                        worktree_path=td,
                        candidate_digest="0" * 64,
                        ports=[9000],
                        port_observer=LocalPortObserver(),
                    )

        for unchanged in (b"32768\n", b"99999\n"):
            self.assertTrue(admit(unchanged, unchanged)["allowed"])
        for before, after in (
            (b"99999\n", b"32768\n"),
            (b"32768\n", b"99999\n"),
            (b"32768\n", b"32767\n"),
            (b"32768\n", b""),
            (b"32768\n", b"32768"),
            (b"32768\n", b"300\n"),
            (b"32768\n", FileNotFoundError(errno.ENOENT, "No such file or directory")),
            (b"32768\n", PermissionError(errno.EACCES, "Permission denied")),
        ):
            with (
                self.subTest(before=before, after=after),
                self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE),
            ):
                admit(before, after)

    def test_linux_pid_max_reader_runs_in_full_on_both_sides_of_ss_capture(self):
        # The second attestation is the same strict reader as the first: a
        # fresh open of the fixed path with O_NOFOLLOW, which refuses a
        # symbolic link as the final path component only, a regular-file
        # check and one complete read.
        output = b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=123,fd=3))\n'

        def observe(fake, change):
            def run_ss(args, **kwargs):
                change(fake)
                return subprocess.CompletedProcess(args, 0, output, b"")

            with (
                mock.patch("sys.platform", "linux"),
                mock.patch.object(
                    LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
                ),
                mock.patch("obveri.preflight.os", fake),
                mock.patch("obveri.preflight.subprocess.run", side_effect=run_ss),
            ):
                return LocalPortObserver().listening_pids([9000])

        def content(*chunks):
            return lambda fake: setattr(fake, "content", list(chunks))

        def file_type(mode):
            return lambda fake: setattr(fake, "mode", mode | 0o644)

        def open_error(code):
            return lambda fake: setattr(fake, "content", OSError(code, os.strerror(code)))

        fake = FakeLivePidMaxOs([b"99999\n"])
        self.assertEqual(observe(fake, content(b"99999\n")), {9000: [123]})
        self.assertEqual(
            fake.opened,
            [("/proc/sys/kernel/pid_max", fake.O_RDONLY | fake.O_NOFOLLOW)] * 2,
        )
        self.assertEqual(fake.closed, [7, 7])
        changes = {
            "lowered": content(b"32768\n"),
            "raised": content(b"4194304\n"),
            "emptied": content(),
            "unterminated": content(b"99999"),
            "same value split over two reads": content(b"999", b"99\n"),
            "same value followed by more data": content(b"99999\n", b"1"),
            "same value then a read error": content(
                b"99999\n", OSError(errno.EIO, "Input/output error")
            ),
            "read error": content(OSError(errno.EIO, "Input/output error")),
            "same value behind a final-component symbolic link": open_error(errno.ELOOP),
            "removed": open_error(errno.ENOENT),
            "permission withdrawn": open_error(errno.EACCES),
            "same value in a directory": file_type(stat.S_IFDIR),
            "same value in a fifo": file_type(stat.S_IFIFO),
            "same value in a character device": file_type(stat.S_IFCHR),
        }
        for name, change in changes.items():
            fake = FakeLivePidMaxOs([b"99999\n"])
            with self.subTest(change=name):
                with self.assertRaisesRegex(RuntimeError, self.UNAVAILABLE):
                    observe(fake, change)
                # The first read completed and every opened descriptor was
                # closed, whether or not the second open succeeded.
                self.assertEqual(fake.closed, [7] * len(fake.opened))
                self.assertIn(len(fake.opened), (1, 2))

    def test_linux_pid_max_reader_returns_one_complete_regular_file_read(self):
        fake = FakePidMaxOs([b"99999\n"])
        with mock.patch("obveri.preflight.os", fake):
            self.assertEqual(LocalPortObserver._linux_pid_max_evidence(), b"99999\n")
        self.assertEqual(
            fake.opened,
            [("/proc/sys/kernel/pid_max", fake.O_RDONLY | fake.O_NOFOLLOW)],
        )
        self.assertEqual(fake.closed, [7])
        # The longest value the evidence grammar allows fits in the one read.
        for longest in (b"4194304\n", b"9999999\n"):
            fake = FakePidMaxOs([longest])
            with mock.patch("obveri.preflight.os", fake):
                self.assertEqual(LocalPortObserver._linux_pid_max_evidence(), longest)
            self.assertEqual(fake.closed, [7])
        cases = {
            "directory": FakePidMaxOs([b"99999\n"], mode=stat.S_IFDIR | 0o755),
            "fifo": FakePidMaxOs([b"99999\n"], mode=stat.S_IFIFO | 0o644),
            "character device": FakePidMaxOs([b"99999\n"], mode=stat.S_IFCHR | 0o644),
            "socket": FakePidMaxOs([b"99999\n"], mode=stat.S_IFSOCK | 0o644),
            "read split in two": FakePidMaxOs([b"999", b"99\n"]),
            "data after the read": FakePidMaxOs([b"99999\n", b"4194304\n"]),
            "longer than one read": FakePidMaxOs([b"4194304\n4194304\n"]),
            "canonical prefix of a longer file": FakePidMaxOs([b"32768\n" + b"0" * 64]),
            "read error": FakePidMaxOs([OSError(errno.EIO, "Input/output error")]),
            "late read error": FakePidMaxOs(
                [b"99999\n", OSError(errno.EIO, "Input/output error")]
            ),
        }
        for name, fake in cases.items():
            with (
                self.subTest(name=name),
                mock.patch("obveri.preflight.os", fake),
                self.assertRaises(OSError),
            ):
                LocalPortObserver._linux_pid_max_evidence()
            self.assertEqual(fake.closed, [7], name)

    def test_linux_owner_evidence_rejects_non_canonical_or_out_of_range_fd(self):
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,fd=03))',
                b'users:(("x",pid=123,fd=00))',
                b'users:(("x",pid=123,fd=2147483648))',
                b'users:(("x",pid=123,fd=99999999999999999999))',
            ]
        )
        # ss prints the descriptor as a non-negative C int.
        for cell in (
            b'users:(("x",pid=123,fd=0))',
            b'users:(("x",pid=123,fd=2147483647))',
        ):
            self.assertEqual(self.linux_owner_cell_pids(cell), [123])

    def test_linux_owner_evidence_rejects_repeated_process_descriptor(self):
        # One process cannot hold one descriptor number twice, so a repeated
        # (pid, fd) pair is not something ss can print.
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("x",pid=123,fd=3),("x",pid=123,fd=3))',
                b'users:(("x",pid=123,fd=3),("y",pid=123,fd=3))',
                b'users:(("x",pid=123,fd=3),("y",pid=456,fd=4),("x",pid=123,fd=3))',
            ]
        )
        # Native shapes: one process holding two descriptors for the socket,
        # and two processes that use the same descriptor number.
        self.assertEqual(
            self.linux_owner_cell_pids(
                b'users:(("x",pid=123,fd=3),("x",pid=123,fd=4))'
            ),
            [123],
        )
        self.assertEqual(
            self.linux_owner_cell_pids(
                b'users:(("x",pid=456,fd=3),("x",pid=123,fd=3))'
            ),
            [123, 456],
        )

    def test_linux_owner_evidence_bounds_process_name(self):
        # The kernel limits a task name to 15 bytes and ss reads it into a
        # 16-byte buffer, stopping at the first closing parenthesis.
        self.assert_linux_owner_cells_rejected(
            [
                b'users:(("sixteen_bytes_xx",pid=123,fd=3))',
                'users:(("éééééééé",pid=123,fd=3))'.encode("utf-8"),
                b'users:(("x pid=999 any text at all users:((",pid=123,fd=3))',
                b'users:(("a)b",pid=123,fd=3))',
                b'users:(("a\x1b[2Kb",pid=123,fd=3))',
                b'users:(("a\x7fb",pid=123,fd=3))',
                b'users:(("a\x00b",pid=123,fd=3))',
                'users:(("a‮b",pid=123,fd=3))'.encode("utf-8"),
                'users:(("a​b",pid=123,fd=3))'.encode("utf-8"),
            ]
        )
        for cell in (
            b'users:(("fifteen_bytes_x",pid=123,fd=3))',
            'users:(("ééééééé",pid=123,fd=3))'.encode("utf-8"),
            b'users:(("",pid=123,fd=3))',
            b'users:(("two words",pid=123,fd=3))',
            b'users:(("pid=7",pid=123,fd=3))',
            b'users:(("users:((",pid=123,fd=3))',
        ):
            with self.subTest(cell=cell):
                self.assertEqual(self.linux_owner_cell_pids(cell), [123])

    def test_linux_malformed_rows_and_stderr_fail_closed(self):
        valid = (
            b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* '
            b'users:(("x",pid=123,fd=3))\n'
        )
        cases = [
            (b"tcp LISTEN 0 5 127.0.0.1:9000\n", b""),
            (valid, b"permission denied\n"),
        ]
        for output, error in cases:
            with (
                self.subTest(output=output, error=error),
                mock.patch("sys.platform", "linux"),
                mock.patch.object(
                    LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
                ),
                self.linux_pid_max(),
                mock.patch(
                    "obveri.preflight.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, output, error),
                ),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver().listening_pids([9000])

    def test_windows_empty_inventory_fails_closed(self):
        with (
            mock.patch("sys.platform", "win32"),
            mock.patch("obveri.preflight.os.name", "nt"),
            mock.patch.object(
                LocalPortObserver,
                "_windows_netstat",
                return_value="C:/Windows/System32/netstat.exe",
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, b"", b""),
            ),
            self.assertRaises(RuntimeError),
        ):
            LocalPortObserver().listening_pids([9000])

    def test_windows_inventories_require_attested_schema_and_protocol(self):
        header = (
            b"Active Connections\n"
            b"Proto Local Address Foreign Address State PID\n"
        )
        cases = [
            ("missing inventory", "udp", b"", 0),
            ("invalid utf8", "tcpv6", b"\xff\n", 0),
            ("nonzero exit", "udpv6", header, 1),
            (
                "protocol mismatch",
                "tcp",
                header + b"UDP 127.0.0.1:9000 *:* 123\n",
                0,
            ),
            (
                "address-family mismatch",
                "tcpv6",
                header + b"TCP 127.0.0.1:9000 0.0.0.0:0 LISTENING 123\n",
                0,
            ),
        ]
        for name, bad_protocol, bad_output, returncode in cases:
            def run_netstat(args, **kwargs):
                protocol = args[-1]
                output = bad_output if protocol == bad_protocol else header
                code = returncode if protocol == bad_protocol else 0
                return subprocess.CompletedProcess(args, code, output, b"")

            with (
                self.subTest(name=name),
                mock.patch("sys.platform", "win32"),
                mock.patch("obveri.preflight.os.name", "nt"),
                mock.patch.object(
                    LocalPortObserver,
                    "_windows_netstat",
                    return_value="C:/Windows/System32/netstat.exe",
                ),
                mock.patch(
                    "obveri.preflight.subprocess.run",
                    side_effect=run_netstat,
                ),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver().listening_pids([9000])

    def test_windows_parity_including_unknown_pid(self):
        header = (
            b"Active Connections\n"
            b"Proto Local Address Foreign Address State PID\n"
        )
        outputs = {
            "tcp": header + b"TCP 127.0.0.1:9000 0.0.0.0:0 LISTENING 123\n",
            "tcpv6": header + b"TCP [::]:9000 [::]:0 ESTABLISHED 456\n",
            "udp": header,
            "udpv6": header + b"UDP [::]:9001 *:* 0\n",
        }

        def run_netstat(args, **kwargs):
            return subprocess.CompletedProcess(args, 0, outputs[args[-1]], b"")

        with (
            mock.patch("sys.platform", "win32"),
            mock.patch("obveri.preflight.os.name", "nt"),
            mock.patch.object(
                LocalPortObserver,
                "_windows_netstat",
                return_value="C:/Windows/System32/netstat.exe",
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                side_effect=run_netstat,
            ) as run,
        ):
            self.assertEqual(
                LocalPortObserver().listening_pids([9000, 9001]),
                {9000: [123], 9001: [-1]},
            )
            self.assertEqual(
                [c.args[0][-1] for c in run.call_args_list],
                ["tcp", "tcpv6", "udp", "udpv6"],
            )
            self.assertTrue(all(not c.kwargs.get("text", False) for c in run.call_args_list))
            self.assertTrue(all(not c.kwargs["check"] for c in run.call_args_list))

    def test_windows_malformed_rows_and_stderr_fail_closed(self):
        valid = b"TCP 127.0.0.1:9000 0.0.0.0:0 LISTENING 123\n"
        cases = [
            (b"TCP 127.0.0.1:9000\n", b""),
            (valid, b"access denied\n"),
        ]
        for output, error in cases:
            with (
                self.subTest(output=output, error=error),
                mock.patch("sys.platform", "win32"),
                mock.patch("obveri.preflight.os.name", "nt"),
                mock.patch.object(
                    LocalPortObserver,
                    "_windows_netstat",
                    return_value="C:/Windows/System32/netstat.exe",
                ),
                mock.patch(
                    "obveri.preflight.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, output, error),
                ),
                self.assertRaises(RuntimeError),
            ):
                LocalPortObserver().listening_pids([9000])

    def test_unsupported_platform_fails_closed(self):
        with (
            mock.patch("sys.platform", "plan9"),
            mock.patch("obveri.preflight.os.name", "posix"),
            self.assertRaisesRegex(RuntimeError, "unsupported platform"),
        ):
            LocalPortObserver().listening_pids([9000])

    def test_real_pid_and_unknown_listener_all_four_bindings(self):
        # No platform skip: the shared public observer contract applies everywhere.
        for family, host in [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")]:
            for kind in [socket.SOCK_STREAM, socket.SOCK_DGRAM]:
                with (
                    self.subTest(family=family, kind=kind),
                    socket.socket(family, kind) as bound,
                    tempfile.TemporaryDirectory() as td,
                ):
                    bound.bind((host, 0))
                    if kind == socket.SOCK_STREAM:
                        bound.listen(1)
                    port = bound.getsockname()[1]
                    self.assertIn(
                        os.getpid(), LocalPortObserver().listening_pids([port])[port]
                    )
                    with Registry.open(Path(td) / "resources.db") as registry:
                        result = preflight_scope(
                            registry,
                            project_path=td,
                            worktree_path=td,
                            candidate_digest="0" * 64,
                            ports=[port],
                        )
                    self.assertFalse(result["allowed"])
                    self.assertEqual(
                        result["blockers"][0]["code"], "UNKNOWN_PORT_LISTENER"
                    )
                    self.assertIn(os.getpid(), result["blockers"][0]["observed_pids"])
                    self.assertEqual(bound.getsockname()[1], port)

    def test_darwin_parses_pid_and_both_protocols(self):
        with (
            mock.patch.object(LocalPortObserver, "_darwin_inventory", return_value={}),
            mock.patch("sys.platform", "darwin"),
            mock.patch.object(
                LocalPortObserver,
                "_darwin_lsof",
                return_value="/usr/sbin/lsof",
                create=True,
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, SAMPLE, ""),
            ) as run,
        ):
            self.assertEqual(
                LocalPortObserver().listening_pids([9000, 9001, 9002]),
                {9000: [123], 9001: [123], 9002: []},
            )
            args, kw = run.call_args
            self.assertEqual(args[0][0], "/usr/sbin/lsof")
            self.assertFalse(kw.get("shell", False))
            self.assertEqual(kw["timeout"], 5)


class LinuxPidCeilingOrderTests(unittest.TestCase):
    """Pin where the second kernel.pid_max attestation sits in an observation.

    The observer's own steps are wrapped and not replaced: the real ceiling
    validation, the real `_native_lines`, the real row pattern, the real
    endpoint parser and the real owner parser all run, and each records that
    it ran. Only the kernel.pid_max bytes and the `ss` process are synthetic.

    The same checks then run against deliberately wrong copies of the
    observer, compiled from the production source with one exact textual
    change each, to show which check notices which mistake.
    """

    UNAVAILABLE = "^local port observation unavailable$"
    PORTS = (9000, 9001)
    OWNER_ROW = b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=%d,fd=3))\n'
    ATTRIBUTED = OWNER_ROW % 123
    INVISIBLE = b"udp UNCONN 0 0 127.0.0.1:9001 0.0.0.0:*    \n"

    # One successful attestation: the evidence was read and then validated.
    ATTESTED = ["pid_max read", "pid_max attested"]
    SS = ["ss started", "ss returned"]
    DECODED = ["_native_lines entered", "_native_lines returned"]
    # A row is matched, then its local and its peer endpoint are parsed. Only
    # a row with a non-empty Process cell reaches the owner parser.
    ROW = ["row matched", "endpoint parsed", "endpoint parsed"]
    OWNED_ROW = ROW + ["owner cell parsed"]
    # Everything an observation does before it may interpret the capture.
    BRACKET = ATTESTED + SS + ATTESTED

    # capture -> (ss stdout, observation, steps taken to interpret it)
    CAPTURES = {
        "empty capture": (b"", {9000: [], 9001: []}, []),
        "owner-invisible row": (INVISIBLE, {9000: [], 9001: [-1]}, ROW),
        "attributed row": (ATTRIBUTED, {9000: [123], 9001: []}, OWNED_ROW),
        "both rows": (
            INVISIBLE + ATTRIBUTED,
            {9000: [123], 9001: [-1]},
            ROW + OWNED_ROW,
        ),
    }

    def trace(self, observer, output, *, before, after):
        """Run one Linux observation and return its outcome and its steps.

        kernel.pid_max is `before` until `ss` is running and `after` from
        then on; an exception instance models a read that fails. The outcome
        is the mapping the observation returned, or the RuntimeError it
        raised. The steps are recorded in the order they happened.
        """
        events = []
        kernel = {"pid_max": before}
        real_ceiling = observer._linux_pid_ceiling
        real_lines = observer._native_lines
        real_endpoint = observer._endpoint_port
        real_owners = observer._ss_owner_pids
        real_fullmatch = re.fullmatch

        def read_pid_max():
            events.append("pid_max read")
            if isinstance(kernel["pid_max"], BaseException):
                raise kernel["pid_max"]
            return kernel["pid_max"]

        def attest():
            ceiling = real_ceiling()
            events.append("pid_max attested")
            return ceiling

        def run_ss(args, **kwargs):
            events.append("ss started")
            kernel["pid_max"] = after
            events.append("ss returned")
            return subprocess.CompletedProcess(args, 0, output, b"")

        def native_lines(*args, **kwargs):
            events.append("_native_lines entered")
            lines = real_lines(*args, **kwargs)
            events.append("_native_lines returned")
            return lines

        def fullmatch(*args, **kwargs):
            # The Linux adapter calls re.fullmatch only to match a row.
            events.append("row matched")
            return real_fullmatch(*args, **kwargs)

        def endpoint(*args, **kwargs):
            events.append("endpoint parsed")
            return real_endpoint(*args, **kwargs)

        def owners(*args, **kwargs):
            events.append("owner cell parsed")
            return real_owners(*args, **kwargs)

        with (
            mock.patch("sys.platform", "linux"),
            mock.patch.object(observer, "_posix_ss", return_value="/usr/bin/ss"),
            mock.patch.object(
                observer, "_linux_pid_max_evidence", side_effect=read_pid_max
            ),
            mock.patch.object(observer, "_linux_pid_ceiling", side_effect=attest),
            mock.patch.object(observer, "_native_lines", side_effect=native_lines),
            mock.patch.object(observer, "_endpoint_port", side_effect=endpoint),
            mock.patch.object(observer, "_ss_owner_pids", side_effect=owners),
            mock.patch.object(re, "fullmatch", side_effect=fullmatch),
            mock.patch("obveri.preflight.subprocess.run", side_effect=run_ss),
        ):
            try:
                outcome = observer().listening_pids(list(self.PORTS))
            except RuntimeError as exc:
                outcome = exc
        return outcome, events

    def assert_unavailable(self, outcome, label):
        self.assertIsInstance(outcome, RuntimeError, label)
        self.assertRegex(str(outcome), self.UNAVAILABLE, label)

    # The checks take the observer class so that they can also judge a wrong
    # copy of it. They use no subTest: a subTest records a failure and carries
    # on, and a wrong copy has to be seen to fail.

    def check_second_attestation_precedes_interpretation(self, observer):
        # Both attestations have succeeded, the second after `ss` returned,
        # before `_native_lines` is entered and so before any row is matched
        # or any endpoint or owner cell is parsed. Nothing is attested later.
        for label, (output, observation, interpreted) in self.CAPTURES.items():
            outcome, events = self.trace(
                observer, output, before=LINUX_PID_MAX, after=LINUX_PID_MAX
            )
            self.assertEqual(outcome, observation, label)
            self.assertEqual(events, self.BRACKET + self.DECODED + interpreted, label)

    def check_refused_capture_is_never_interpreted(self, observer):
        # Every capture here is valid under the value read before `ss` and
        # under the value read after it. When the second attestation differs
        # or fails, the observation ends there: `_native_lines` is not
        # entered and no row, endpoint or owner cell is looked at.
        refusals = {
            "lowered": (b"301\n", self.BRACKET),
            "raised": (b"99999\n", self.BRACKET),
            "malformed": (b"", self.BRACKET[:-1]),
            "unreadable": (
                OSError(errno.EIO, "Input/output error"),
                self.BRACKET[:-1],
            ),
        }
        for capture, (output, _, _) in self.CAPTURES.items():
            for change, (after, steps) in refusals.items():
                label = f"{capture}, pid_max {change}"
                outcome, events = self.trace(
                    observer, output, before=LINUX_PID_MAX, after=after
                )
                self.assert_unavailable(outcome, label)
                self.assertEqual(events, steps, label)

    def check_ceiling_is_neither_the_later_nor_the_lower_value(self, observer):
        # Control: PID 40000 is an owner under one unchanged 99999.
        outcome, _ = self.trace(
            observer, self.OWNER_ROW % 40000, before=b"99999\n", after=b"99999\n"
        )
        self.assertEqual(outcome, {9000: [40000], 9001: []})
        for label, pid, before, after in (
            ("owner valid under both values, lowered", 123, b"99999\n", b"32768\n"),
            ("owner valid under both values, raised", 123, b"32768\n", b"99999\n"),
            ("owner valid under the later value only", 40000, b"32768\n", b"99999\n"),
            ("owner valid under the earlier value only", 40000, b"99999\n", b"32768\n"),
        ):
            outcome, _ = self.trace(
                observer, self.OWNER_ROW % pid, before=before, after=after
            )
            self.assert_unavailable(outcome, label)

    def check_empty_capture_needs_both_attestations(self, observer):
        # An empty capture has no owner to bound and reports every port free,
        # so it is the capture a skipped second attestation would cost most.
        outcome, _ = self.trace(
            observer, b"", before=LINUX_PID_MAX, after=LINUX_PID_MAX
        )
        self.assertEqual(outcome, {9000: [], 9001: []})
        for label, after in (
            ("lowered", b"301\n"),
            ("raised", b"99999\n"),
            ("malformed", b""),
            ("unreadable", OSError(errno.EIO, "Input/output error")),
            ("removed", FileNotFoundError(errno.ENOENT, "No such file or directory")),
        ):
            outcome, _ = self.trace(observer, b"", before=LINUX_PID_MAX, after=after)
            self.assert_unavailable(outcome, label)

    CHECKS = {
        "order": check_second_attestation_precedes_interpretation,
        "refusal": check_refused_capture_is_never_interpreted,
        "ceiling": check_ceiling_is_neither_the_later_nor_the_lower_value,
        "empty": check_empty_capture_needs_both_attestations,
    }

    def test_linux_second_pid_max_attestation_precedes_capture_interpretation(self):
        self.check_second_attestation_precedes_interpretation(LocalPortObserver)

    def test_linux_refused_capture_is_never_interpreted(self):
        self.check_refused_capture_is_never_interpreted(LocalPortObserver)

    def test_linux_pid_ceiling_is_neither_the_later_nor_the_lower_value(self):
        self.check_ceiling_is_neither_the_later_nor_the_lower_value(LocalPortObserver)

    def test_linux_empty_capture_needs_both_pid_max_attestations(self):
        self.check_empty_capture_needs_both_attestations(LocalPortObserver)

    # Exact production text of the second attestation and of the two places a
    # mistake could move it to. Every anchor must occur exactly once in
    # src/obveri/preflight.py, so a change to these lines fails the wrong-copy
    # tests instead of leaving them judging code that no longer exists.
    SECOND_ATTESTATION_CONDITION = (
        "                if self._linux_pid_ceiling() != pid_ceiling:\n"
    )
    SECOND_ATTESTATION = SECOND_ATTESTATION_CONDITION + (
        '                    raise ValueError("pid_max changed during ss inventory capture")\n'
    )
    DECODE = "                lines = self._native_lines(result, allow_crlf=False)\n"
    END_OF_ROWS = (
        "                        found[local_port].extend(pids)\n"
        "            except (OSError, subprocess.SubprocessError, UnicodeError, ValueError) as exc:\n"
    )

    # wrong copy -> exact (production text, replacement) pairs
    MUTANTS = {
        "second read after _native_lines": [
            (SECOND_ATTESTATION + DECODE, DECODE + SECOND_ATTESTATION),
        ],
        "second read after owner parsing": [
            (SECOND_ATTESTATION + DECODE, DECODE),
            (
                END_OF_ROWS,
                END_OF_ROWS.replace("\n", "\n" + SECOND_ATTESTATION, 1),
            ),
        ],
        "later value only": [
            (
                SECOND_ATTESTATION,
                "                pid_ceiling = self._linux_pid_ceiling()\n",
            ),
        ],
        "lower value only": [
            (
                SECOND_ATTESTATION,
                "                pid_ceiling = min(pid_ceiling, self._linux_pid_ceiling())\n",
            ),
        ],
        "second read skipped on empty output": [
            (
                SECOND_ATTESTATION_CONDITION,
                "                if result.stdout and self._linux_pid_ceiling() != pid_ceiling:\n",
            ),
        ],
    }

    def observer_variant(self, replacements):
        """Compile the production module with exact replacements applied."""
        module = sys.modules[LocalPortObserver.__module__]
        source = Path(module.__file__).read_text(encoding="utf-8")
        for production, replacement in replacements:
            self.assertEqual(
                source.count(production), 1, f"anchor not unique: {production!r}"
            )
            source = source.replace(production, replacement)
        name = module.__name__ + "_variant"
        variant = types.ModuleType(name)
        variant.__package__ = module.__package__
        variant.__file__ = module.__file__
        sys.modules[name] = variant
        try:
            exec(compile(source, module.__file__, "exec"), variant.__dict__)
        finally:
            del sys.modules[name]
        return variant.LocalPortObserver

    def failed_checks(self, observer):
        failed = set()
        for name, check in self.CHECKS.items():
            try:
                check(self, observer)
            except AssertionError:
                failed.add(name)
        return failed

    def unchanged(self, observer, capture):
        output = self.CAPTURES[capture][0]
        return self.trace(observer, output, before=LINUX_PID_MAX, after=LINUX_PID_MAX)

    def test_unchanged_copy_of_the_observer_passes_every_check(self):
        # Control for the wrong copies below: the production source compiled
        # the same way, with nothing replaced, is a distinct class that every
        # check accepts. A wrong copy therefore fails because of its one
        # change and not because of how it was built.
        copy = self.observer_variant([])
        self.assertIsNot(copy, LocalPortObserver)
        self.assertEqual(self.failed_checks(copy), set())
        self.assertEqual(self.failed_checks(LocalPortObserver), set())

    def test_second_read_moved_after_native_lines_is_detected(self):
        wrong = self.observer_variant(self.MUTANTS["second read after _native_lines"])
        # It still refuses a changed value, so only the recorded order and the
        # interpretation of a capture it goes on to refuse give it away.
        self.assertEqual(self.failed_checks(wrong), {"order", "refusal"})
        outcome, events = self.unchanged(wrong, "both rows")
        self.assertEqual(outcome, {9000: [123], 9001: [-1]})
        self.assertEqual(
            events,
            self.ATTESTED
            + self.SS
            + self.DECODED
            + self.ATTESTED
            + self.ROW
            + self.OWNED_ROW,
        )

    def test_second_read_moved_after_owner_parsing_is_detected(self):
        wrong = self.observer_variant(self.MUTANTS["second read after owner parsing"])
        self.assertEqual(self.failed_checks(wrong), {"order", "refusal"})
        outcome, events = self.unchanged(wrong, "both rows")
        self.assertEqual(outcome, {9000: [123], 9001: [-1]})
        self.assertEqual(
            events,
            self.ATTESTED
            + self.SS
            + self.DECODED
            + self.ROW
            + self.OWNED_ROW
            + self.ATTESTED,
        )

    def test_later_value_used_alone_is_detected(self):
        wrong = self.observer_variant(self.MUTANTS["later value only"])
        # It reads at the right moment, so the order under unchanged evidence
        # is the production order. It is caught by what it accepts.
        self.assertEqual(self.failed_checks(wrong), {"refusal", "ceiling", "empty"})
        outcome, _ = self.trace(
            wrong, self.OWNER_ROW % 40000, before=b"32768\n", after=b"99999\n"
        )
        self.assertEqual(outcome, {9000: [40000], 9001: []})
        outcome, _ = self.trace(wrong, b"", before=b"32768\n", after=b"99999\n")
        self.assertEqual(outcome, {9000: [], 9001: []})

    def test_lower_value_used_alone_is_detected(self):
        wrong = self.observer_variant(self.MUTANTS["lower value only"])
        self.assertEqual(self.failed_checks(wrong), {"refusal", "ceiling", "empty"})
        # An owner below both values is accepted although the kernel gave two
        # different answers around the capture, in either direction.
        for before, after in ((b"99999\n", b"32768\n"), (b"32768\n", b"99999\n")):
            outcome, _ = self.trace(
                wrong, self.OWNER_ROW % 123, before=before, after=after
            )
            self.assertEqual(outcome, {9000: [123], 9001: []}, (before, after))
        # It is not the later-value copy: an owner above the lower value is
        # refused even when the later value would admit it.
        outcome, _ = self.trace(
            wrong, self.OWNER_ROW % 40000, before=b"32768\n", after=b"99999\n"
        )
        self.assert_unavailable(outcome, "owner above the lower value")

    def test_second_read_skipped_on_empty_output_is_detected(self):
        wrong = self.observer_variant(
            self.MUTANTS["second read skipped on empty output"]
        )
        # A capture with a row is still attested twice, so the stale-ceiling
        # check on an owner cannot see this copy.
        self.assertEqual(self.failed_checks(wrong), {"order", "refusal", "empty"})
        outcome, events = self.unchanged(wrong, "empty capture")
        self.assertEqual(outcome, {9000: [], 9001: []})
        self.assertEqual(events, self.ATTESTED + self.SS + self.DECODED)
        # Every port is reported free on evidence the kernel no longer gives.
        for after in (b"301\n", b"", OSError(errno.EIO, "Input/output error")):
            outcome, events = self.trace(
                wrong, b"", before=LINUX_PID_MAX, after=after
            )
            self.assertEqual(outcome, {9000: [], 9001: []}, after)
            self.assertEqual(events, self.ATTESTED + self.SS + self.DECODED, after)


@unittest.skipUnless(
    sys.platform.startswith("linux"), "native Linux kernel.pid_max contract"
)
class NativeLinuxPidCeilingTests(unittest.TestCase):
    """Bind the owner PID ceiling to the kernel these tests run on.

    Only the `ss` inventory is synthetic: no listener can be given a PID the
    running kernel does not allocate.
    """

    ROW = b'tcp LISTEN 0 5 127.0.0.1:9000 0.0.0.0:* users:(("x",pid=%d,fd=3))\n'

    def observe(self, output):
        with (
            mock.patch.object(
                LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
            ),
            mock.patch(
                "obveri.preflight.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0, output, b""),
            ),
        ):
            return LocalPortObserver().listening_pids([9000])

    def test_owner_pid_is_bound_to_the_running_kernel_pid_max(self):
        text = Path("/proc/sys/kernel/pid_max").read_text(encoding="ascii")
        self.assertRegex(text, r"\A[1-9][0-9]*\n\Z")
        pid_max = int(text)
        self.assertLess(os.getpid(), pid_max)
        self.assertEqual(self.observe(self.ROW % os.getpid()), {9000: [os.getpid()]})
        self.assertEqual(self.observe(self.ROW % (pid_max - 1)), {9000: [pid_max - 1]})
        for impossible in (pid_max, pid_max + 1):
            with self.subTest(pid=impossible), self.assertRaises(RuntimeError):
                self.observe(self.ROW % impossible)

    def test_real_sysctl_is_read_on_both_sides_of_a_real_ss_capture(self):
        # Nothing is synthetic here: the real sysctl, the real ss and a real
        # listener. Only the order of the calls is recorded.
        events = []
        real_open, real_run = os.open, subprocess.run

        def recording_open(path, flags, *args, **kwargs):
            if path == LocalPortObserver._LINUX_PID_MAX_PATH:
                events.append("pid_max")
            return real_open(path, flags, *args, **kwargs)

        def recording_run(*args, **kwargs):
            events.append("ss started")
            try:
                return real_run(*args, **kwargs)
            finally:
                events.append("ss returned")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bound:
            bound.bind(("127.0.0.1", 0))
            bound.listen(1)
            port = bound.getsockname()[1]
            with (
                mock.patch("obveri.preflight.os.open", side_effect=recording_open),
                mock.patch(
                    "obveri.preflight.subprocess.run", side_effect=recording_run
                ),
            ):
                observed = LocalPortObserver().listening_pids([port])
        self.assertIn(os.getpid(), observed[port])
        self.assertEqual(
            events, ["pid_max", "ss started", "ss returned", "pid_max"]
        )

    def test_real_capture_is_interpreted_only_after_the_second_real_sysctl_read(self):
        # The real sysctl, the real ss and a real listener again, now with the
        # observer's own interpretation steps recorded as well: the capture is
        # decoded and its owners are parsed only after the second read.
        events = []
        real_open, real_run = os.open, subprocess.run
        real_lines = LocalPortObserver._native_lines
        real_owners = LocalPortObserver._ss_owner_pids

        def recording_open(path, flags, *args, **kwargs):
            if path == LocalPortObserver._LINUX_PID_MAX_PATH:
                events.append("pid_max")
            return real_open(path, flags, *args, **kwargs)

        def recording_run(*args, **kwargs):
            events.append("ss started")
            try:
                return real_run(*args, **kwargs)
            finally:
                events.append("ss returned")

        def recording_lines(*args, **kwargs):
            events.append("_native_lines")
            return real_lines(*args, **kwargs)

        def recording_owners(*args, **kwargs):
            events.append("owner cell parsed")
            return real_owners(*args, **kwargs)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as bound:
            bound.bind(("127.0.0.1", 0))
            bound.listen(1)
            port = bound.getsockname()[1]
            with (
                mock.patch("obveri.preflight.os.open", side_effect=recording_open),
                mock.patch(
                    "obveri.preflight.subprocess.run", side_effect=recording_run
                ),
                mock.patch.object(
                    LocalPortObserver, "_native_lines", side_effect=recording_lines
                ),
                mock.patch.object(
                    LocalPortObserver, "_ss_owner_pids", side_effect=recording_owners
                ),
            ):
                observed = LocalPortObserver().listening_pids([port])
        self.assertIn(os.getpid(), observed[port])
        self.assertEqual(
            events[:5],
            ["pid_max", "ss started", "ss returned", "pid_max", "_native_lines"],
        )
        # This process visibly owns a listener, so at least one owner cell was
        # parsed, and nothing but owner parsing follows the decoding.
        self.assertTrue(events[5:])
        self.assertEqual(set(events[5:]), {"owner cell parsed"})

    def test_pid_max_no_follow_covers_only_the_final_path_component(self):
        # O_NOFOLLOW refuses a symbolic link as the last component of the
        # path and nowhere else. A link above it is resolved like any other
        # directory, which is why /proc, /proc/sys and /proc/sys/kernel are a
        # stated assumption and not something the reader verifies.
        with tempfile.TemporaryDirectory() as td:
            directory = Path(td) / "directory"
            directory.mkdir()
            regular = directory / "pid_max"
            regular.write_bytes(b"32768\n")
            linked_directory = Path(td) / "linked"
            linked_directory.symlink_to(directory, target_is_directory=True)
            final_link = Path(td) / "final"
            final_link.symlink_to(regular)
            with mock.patch.object(
                LocalPortObserver,
                "_LINUX_PID_MAX_PATH",
                str(linked_directory / "pid_max"),
            ):
                self.assertEqual(
                    LocalPortObserver._linux_pid_max_evidence(), b"32768\n"
                )
                self.assertEqual(self.observe(self.ROW % 32767), {9000: [32767]})
            with mock.patch.object(
                LocalPortObserver, "_LINUX_PID_MAX_PATH", str(final_link)
            ):
                with self.assertRaises(OSError) as refused:
                    LocalPortObserver._linux_pid_max_evidence()
                self.assertEqual(refused.exception.errno, errno.ELOOP)
                with self.assertRaises(RuntimeError):
                    self.observe(self.ROW % 32767)

    def test_pid_max_file_changed_during_ss_capture_makes_observation_unavailable(self):
        # The real reader on a real filesystem, with the evidence file changed
        # while the capture is in progress. The running kernel's own
        # kernel.pid_max is shared by the whole host and is not written.
        def observe_while(change):
            def run_ss(args, **kwargs):
                change()
                return subprocess.CompletedProcess(args, 0, self.ROW % 123, b"")

            with (
                mock.patch.object(
                    LocalPortObserver, "_posix_ss", return_value="/usr/bin/ss"
                ),
                mock.patch("obveri.preflight.subprocess.run", side_effect=run_ss),
            ):
                return LocalPortObserver().listening_pids([9000])

        def write(evidence, content):
            return lambda: evidence.write_bytes(content)

        def link_to_twin(evidence):
            def change():
                twin = evidence.with_name("twin")
                twin.write_bytes(b"99999\n")
                evidence.unlink()
                evidence.symlink_to(twin)

            return change

        def directory(evidence):
            def change():
                evidence.unlink()
                evidence.mkdir()

            return change

        changes = {
            "lowered": lambda evidence: write(evidence, b"32768\n"),
            "raised": lambda evidence: write(evidence, b"4194304\n"),
            "lowered by one": lambda evidence: write(evidence, b"99998\n"),
            "emptied": lambda evidence: write(evidence, b""),
            "unterminated": lambda evidence: write(evidence, b"99999"),
            "oversized": lambda evidence: write(evidence, b"99999\n" + b"0" * 4096),
            "out of range": lambda evidence: write(evidence, b"300\n"),
            "removed": lambda evidence: evidence.unlink,
            "same value behind a final-component symbolic link": link_to_twin,
            "directory": directory,
        }
        with tempfile.TemporaryDirectory() as td:
            for index, (name, change) in enumerate(
                [("rewritten unchanged", None), *changes.items()]
            ):
                case = Path(td) / str(index)
                case.mkdir()
                evidence = case / "pid_max"
                evidence.write_bytes(b"99999\n")
                with (
                    self.subTest(change=name),
                    mock.patch.object(
                        LocalPortObserver, "_LINUX_PID_MAX_PATH", str(evidence)
                    ),
                ):
                    if change is None:
                        # Control: the same bytes written again are one value.
                        self.assertEqual(
                            observe_while(write(evidence, b"99999\n")),
                            {9000: [123]},
                        )
                    else:
                        with self.assertRaises(RuntimeError):
                            observe_while(change(evidence))

    def test_pid_max_evidence_is_the_kernel_sysctl_bytes(self):
        self.assertEqual(
            LocalPortObserver._linux_pid_max_evidence(),
            Path("/proc/sys/kernel/pid_max").read_bytes(),
        )

    def test_pid_max_reader_rejects_unexpected_file_shapes(self):
        with tempfile.TemporaryDirectory() as td:
            regular = Path(td) / "pid_max"
            regular.write_bytes(b"32768\n")
            link = Path(td) / "link"
            link.symlink_to(regular)
            directory = Path(td) / "directory"
            directory.mkdir()
            oversized = Path(td) / "oversized"
            oversized.write_bytes(b"32768\n" + b"0" * 4096)
            padded = Path(td) / "padded"
            padded.write_bytes(b"32768\n\n")
            empty = Path(td) / "empty"
            empty.write_bytes(b"")
            # Control: the same reader accepts canonical bytes in a regular
            # file, so each rejection below is caused by the file's shape.
            with mock.patch.object(
                LocalPortObserver, "_LINUX_PID_MAX_PATH", str(regular)
            ):
                self.assertEqual(self.observe(self.ROW % 32767), {9000: [32767]})
                with self.assertRaises(RuntimeError):
                    self.observe(self.ROW % 32768)
            for path in (link, directory, oversized, padded, empty, Path(td) / "gone"):
                with (
                    self.subTest(path=path.name),
                    mock.patch.object(
                        LocalPortObserver, "_LINUX_PID_MAX_PATH", str(path)
                    ),
                    self.assertRaises(RuntimeError),
                ):
                    self.observe(self.ROW % 123)
