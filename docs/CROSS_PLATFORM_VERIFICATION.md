# Cross-platform verification

Obveri is intended to support Windows, macOS and Linux. Support is earned per operating system; a shared Python test suite or a mocked platform API is not enough.

This runbook records what can be verified now and the acceptance bar for future native lifecycle brokers.

## Current support boundary

| Capability | Windows | macOS | Linux |
|---|---:|---:|---:|
| Package install, registry, ownership and admission | Current verification platform | Needs native evidence | Needs native evidence |
| Read-only process observation | Implemented and exercised | Needs native evidence | Linux M1 passed native checks on one host with Python 3.11/3.12/3.14; candidate-specific evidence |
| Read-only TCP/UDP port observation (IPv4/IPv6) | Implemented and exercised | Darwin M1 passed native checks on macOS 15.4.1 arm64; candidate-specific evidence | Needs native evidence |
| Managed start/status/closeout | Trusted-user alpha | Not implemented | Not implemented |
| Descendant containment | Job Object alpha | Not implemented | Not implemented |
| Authenticated local broker transport | Named Pipe alpha | Not implemented | Not implemented |

Do not describe macOS or Linux as supported lifecycle platforms until their native broker and containment tests pass. A successful package install proves packaging, not lifecycle control.

## Automated regression matrix

`.github/workflows/ci.yml` automatically runs on pull requests and pushes targeting `main` or `feat/golden-path-alpha`, plus manual dispatch. Its test matrix executes the full repository suite on `ubuntu-latest`, `macos-latest` and `windows-latest` with Python 3.11 and 3.14. The package job is gated on every matrix job, builds the Obveri distribution, installs it into a clean environment, and invokes the installed `obveri` and `obveri-broker` console scripts.

This hosted automation is regression and packaging evidence. It does not replace the candidate-bound, on-device Stage B record required before a lifecycle platform is called supported; platform-specific skips must still be reported as skips rather than passes.

### Darwin M1 port-observation evidence and limits

Darwin M1 has native port-observation evidence from one candidate on one macOS 15.4.1 arm64 machine. This is not a guarantee of compatibility or complete visibility across all macOS versions or security policies, and does not establish stronger process-identity assurance.

The adapter uses trusted `/usr/sbin/lsof` for owner attribution and trusted native `/usr/sbin/netstat` inventory as an occupancy cross-check. Both executables and their ancestors are checked for root ownership, symlinks and group/other write permissions. Commands use absolute paths, no shell, bounded timeouts and a minimal locale-controlled environment. If inventory finds a socket but owner attribution is incomplete, including a hidden co-owner, the result includes unknown ownership and preflight blocks; missing owner attribution never establishes that a port is free. Command failures, diagnostics, malformed required fields and structurally incomplete evidence fail closed.

Owner-attribution identity and occupancy are separate contracts:

- `lsof` duplicate PID blocks and duplicate/conflicting descriptor identities within a PID are rejected.
- `netstat` rows are projected conservatively into occupied ports/PID sets, not used as socket identities. Multiple sockets can share a protocol/family/local endpoint, including with `SO_REUSEPORT`; identical or repeated endpoint rows remain occupancy evidence. Aggregation must never turn an occupied port into a free port and must retain all visible owner PID hints.
- Local native checks demonstrated distinct descriptors and multiple inventory rows sharing an endpoint for TCP/UDP over IPv4/IPv6. The consumed `-anlv` output does not supply an attested stable unique socket identity. Neither raw row equality nor `gencnt` is treated as such an identity; duplicate native socket identities therefore cannot be detected by this adapter. The debugging PCB-address display available with `-A` is not consumed or claimed as a stable lifecycle identity.
- Malformed inventory is unavailable evidence. Any future adapter that uses a proven stable socket identity must reject conflicting records for that identity while allowing distinct identities to share an endpoint; this is not a claim that the current format provides that identity.

Residual risks and boundaries:

- Observations are point-in-time and the snapshots are not atomic; bind/exit races remain possible.
- OS/tool-version output differences may make observation unavailable; unfamiliar formats must not be interpreted as empty inventories.
- Unknown ownership can be blocked even when a PID cannot be attributed, and snapshot drift can conservatively block a scope.
- Successful, structurally complete tool output alone cannot prove the absence of silent whole-record omissions under every OS policy.
- Port observation is not containment or lifecycle assurance. macOS native lifecycle and Stage B remain **NOT IMPLEMENTED**; no macOS lifecycle support is claimed.

### Linux M1 process-observation evidence and limits

Linux M1 has native read-only process-observation evidence from one candidate on one host. Full installed-distribution suites passed on Python 3.11, 3.12 and 3.14 with 160 tests and the expected 47 Windows-only skips on each interpreter. Native probes on all three interpreters covered a live child, stable current-process identity, exited and reaped processes, unreaped zombies and permission-denied executable evidence. This is candidate-specific evidence, not a guarantee across every Linux distribution, kernel or procfs security policy.

The adapter reads `/proc/<pid>/stat` before and after `os.readlink(/proc/<pid>/exe)`. It requires the exact canonical PID, the Linux 3.5+ 52-field stat layout, known one-character process states, exact field separators and numeric post-state fields. Exited, zombie and dead processes are conclusive missing evidence. Permission failures, malformed records, unknown states, missing executable evidence for a still-live process and detected start-time drift fail closed with `ObservationUnavailable`; a literal procfs path is never accepted as executable identity.

Residual risks and boundaries:

- Kernels older than Linux 3.5 expose fewer fields and fail closed; invalid-UTF-8 stat records also fail closed.
- PID plus start time cannot distinguish theoretical same-clock-tick PID reuse, and separate procfs reads are not atomic.
- `execve` between the stat samples keeps PID and start time, so it is not classified as identity drift.
- Process observation is not containment or lifecycle assurance. Linux native lifecycle and Stage B remain **NOT IMPLEMENTED**; no Linux lifecycle support is claimed.

### Linux socket-observation column padding

The Linux adapter runs `ss -H -l -t -u -n -p` from a fixed absolute system path. iproute2 pads every cell of the trailing process column with ASCII spaces to the width of the widest owner in that inventory. When the observing user cannot see a socket's owner, typically because another user owns it, the cell is empty but still padded, so the row ends in spaces instead of ending at the peer address. The adapter removes only trailing ASCII spaces from a row: an owner cell that is absent or empty is reported as occupied with unknown ownership (`-1`), which blocks admission, and is never treated as a free port. Owner text that is present must match the owner grammar in the next section in full; diagnostics, invalid endpoints and non-space padding fail closed.

This behavior was reproduced with iproute2 6.19.0 in an Ubuntu 26.04.1 container, running the suite as an unprivileged user while a listener owned by a different user was present. Before the fix the full suite failed with the same five errors as the hosted Ubuntu jobs; after it, the 212 tests that existed at that commit passed with the expected 56 Windows-only skips on Python 3.11 and 3.14, both with and without the other user's listener, and an unprivileged `preflight_scope` call for that listener's port returned `UNKNOWN_PORT_LISTENER` with observed PID `-1`. A container on a development host is regression evidence only, not candidate-bound native acceptance. A probe that runs as root, or on a host with no listener owned by another user, sees every owner and does not exercise this path.

Known limit from the same native probes: `ss` renders a device-bound dual-stack or IPv6 wildcard listener with the interface name outside the address, for example `*%lo:PORT` or `[::]%eth0:PORT`. That rendering is not in the accepted endpoint grammar. While such a listener exists anywhere on the host, Linux port observation is unavailable and admission blocks; the port is never reported as free. Device-bound IPv4 renderings such as `127.0.0.53%lo:PORT` are accepted.

### Linux socket-owner grammar

With `-p` and without the thread or SELinux options, iproute2 prints a non-empty process cell as `users:(` followed by one entry per process descriptor that holds the socket, joined by single commas, followed by `)`. The adapter accepts a cell only when the whole cell is that text:

```text
CELL  = users:(ENTRY[,ENTRY]...)
ENTRY = ("NAME",pid=PID,fd=FD)
```

- `NAME` is the task name: zero to 15 UTF-8 bytes, printable characters only, with no double quote and no closing parenthesis. Fifteen bytes is the kernel task-name limit, and `ss` stops reading a name at the first closing parenthesis, so `(sd-pam)` is printed as `(sd-pam`. A name can be empty and can contain spaces, commas, an opening parenthesis or the text `pid=`.
- `PID` is canonical ASCII decimal of one to seven digits, from 1 to the largest PID the running kernel attests it allocates; see "Linux owner PID ceiling" below. Signs, leading zeros, other digits and suffixes are rejected.
- `FD` is canonical ASCII decimal from 0 to 2147483647. That ceiling is syntactic: it is the largest value of the signed C `int` in which `ss` holds a descriptor number, so it bounds what the parser reads. It is not a claim about the running kernel, and no runtime descriptor limit is consulted.
- A process/descriptor pair may appear once. One process holding the socket through several descriptors and several processes sharing it are native shapes; the result is the set of distinct PIDs.

The cell is parsed from left to right and must be consumed completely. The adapter never searches the cell for `pid=`. Concatenated or repeated `users:` groups, text before, between or after entries, unknown fields such as `tid=`, `proc_ctx=` or `uid=`, misplaced, duplicate or missing fields, non-canonical or out-of-range numbers, unbalanced or missing delimiters, missing or doubled separators and trailing text make Linux port observation unavailable, so admission blocks and no port is reported as free or attributed.

`ss` prints the task name unescaped and a process chooses its own name. A process that renamed itself `x",pid=1,fd=3` made native `ss` print `users:(("x",pid=1,fd=3",pid=26,fd=26))`. The parser before this change, which checked the start and end of the cell and then searched for `pid=`, reported that socket as owned by PID 1 and PID 26, and reported a process named `pid=7` as PID 7 as well as its real PID. A name containing a double quote cannot be delimited with certainty, so the adapter now rejects it. The consequence is deliberate: while a listener that the observing user can attribute has a double quote or a non-printable character in its process name, Linux port observation is unavailable for every port and admission blocks. A listener owned by another user has an empty cell for an unprivileged observer and is unaffected.

This grammar was read from the iproute2 6.19.0 source and verified in an Ubuntu 26.04.1 container with iproute2 6.19.0, as uid 1000 beside a root-owned TCP and UDP listener. Real listeners named `plain`, `two words`, `pid=7`, `(sd-pam)`, `a,b=c:d/e`, `fifteen_bytes_x`, `)lead` and `café`, plus one socket held through two descriptors each by two processes, were attributed to exactly their real PIDs; the root-owned listener's port returned `UNKNOWN_PORT_LISTENER` with observed PID `-1`; and real listeners named `x",pid=1,fd=3` and `q"uote` each made observation unavailable. The full suite passed there with the 225 tests that existed at that commit and the expected 56 Windows-only skips on Python 3.11.15 and 3.14.4, both with and without the root-owned listener. The same probe against the previous parser reported the forged PIDs described above. A container on a development host is regression evidence only, not candidate-bound native acceptance, and other iproute2 versions were not probed.

### Linux owner PID ceiling

Linux has no single maximum PID. The kernel's compiled limit is `PID_MAX_LIMIT` in `include/linux/threads.h`: `PAGE_SIZE * 8` when the kernel is built with `CONFIG_BASE_SMALL`, otherwise 4194304 when a kernel `long` is wider than four bytes and 32768 when it is not. The limit in force is the `kernel.pid_max` sysctl. The kernel accepts a value for it only between a floor of at least 301 and its own compiled `PID_MAX_LIMIT`, and it allocates PIDs strictly below it: "PIDs of value `pid_max` or larger are not allocated" (`Documentation/admin-guide/sysctl/kernel.rst`). The largest PID a kernel allocates is therefore `pid_max - 1`.

The adapter uses no constant as the owner bound. On every observation it reads `/proc/sys/kernel/pid_max` before it starts `ss` and again as soon as `ss` returns, and accepts an owner PID only from 1 to that value minus one and only when both reads report the same value; "Linux PID ceiling evidence window" below describes what the two reads establish. Each read is validated before it is used:

- The path is fixed and absolute. It is opened read-only with `O_NOFOLLOW`, and the opened file must be a regular file. `O_NOFOLLOW` covers the final path component only: the open fails when `pid_max` itself is a symbolic link. It does not cover `/proc`, `/proc/sys` or `/proc/sys/kernel`. The kernel resolves those components as it resolves any path, through whatever symbolic link or mount is there, and the adapter does not resolve the path component by component. That those components lead to the kernel's own sysctl is an assumption, stated under "Boundaries of this evidence" below, and not something the reader verifies.
- One read of at most 8 bytes, the longest accepted value and its line feed, must return the whole content: a following read must return nothing.
- The bytes must be exactly an ASCII decimal number of one to seven digits with no leading zero, followed by one line feed.
- The number must be from 301 to 4194304. This range checks the evidence and is never the owner bound. The kernel source starts the floor of `pid_max` at `RESERVED_PIDS + 1`, which is 301, and only raises it; 4194304 is the largest `PID_MAX_LIMIT` it defines except for a `CONFIG_BASE_SMALL` kernel whose pages are larger than 512 KiB. A kernel that reports a value outside the range is one this adapter has no evidence for, and it is treated as unattested rather than trusted.

Because the owner grammar still reads a PID of at most seven digits and the attested ceiling is at most 4194303, every owner cell accepted now was also accepted before this change; the change only rejects more.

If the file is missing, unreadable, a symbolic link in its final path component, not a regular file, longer than one read, not in that form or outside that range on either read, Linux port observation is unavailable and admission blocks. This applies to every inventory, including an empty one and one whose listeners have no visible owner: a port is never reported as free on a host whose PID ceiling was not attested. The ceiling is read twice for each observation and is never cached or carried into the next one, because `kernel.pid_max` is writable at runtime.

Boundaries of this evidence:

- `kernel.pid_max` limits allocation, not processes that already exist. The kernel range-checks a new value and does not inspect running processes, so a process can keep a PID at or above a value that was lowered later. While such a process visibly owns a listening socket, its owner evidence exceeds the attested ceiling and Linux port observation is unavailable for every port until it exits or the value is raised. The failure is a blocked admission, never a free or attributed port.
- A kernel that reports `pid_max` outside 301 to 4194304 makes Linux port observation unavailable. From the kernel source this is a `CONFIG_BASE_SMALL` kernel with pages larger than 512 KiB; an emulated procfs that reports some other value has the same effect.
- The trust root is the procfs mounted at `/proc`. `ss -p` derives every owner PID from a scan of that same `/proc`; its `PROC_ROOT` override does not apply because the adapter runs `ss` with only `LC_ALL` and `LANG` in its environment. The ceiling therefore depends on nothing the owner evidence did not already depend on. The adapter does not verify the filesystem type of `/proc`.
- The path to the evidence is trusted above its final component. `O_NOFOLLOW` refuses a symbolic link only as the last component, `pid_max`. `/proc`, `/proc/sys` and `/proc/sys/kernel` are not opened one at a time and are not checked: if any of them is a symbolic link, or if another filesystem or file is mounted at or over any of them or over `pid_max` itself, the kernel resolves the path through it and the adapter reads whatever regular file it arrives at as if it were the sysctl. The adapter does not claim component-by-component secure resolution and does not implement it. The explicit assumption is that `/proc` and every component and mount below it on this path belong to the procfs of the observer's own PID namespace. An environment that breaks the assumption can supply any canonical value from 301 to 4194304 as the ceiling, so the owner bound is only as trustworthy as that path; it cannot make the adapter accept an owner PID above 4194303 or a malformed owner cell, and it does not change which sockets `ss` reports.
- Linux v6.6 has one global `pid_max`. In current mainline source it is a property of each PID namespace and the sysctl reports the value for the reading process's namespace. The adapter assumes `/proc` is the procfs instance of the observer's own PID namespace, as the process observer already does. A `/proc` from another namespace can make observation unavailable; it cannot make the adapter accept a PID at or above the kernel's compiled limit, because every namespace's value is bounded by it.

These rules were read from `kernel/pid.c`, `kernel/sysctl.c` and `include/linux/threads.h` in Linux v6.6 and current mainline, from the kernel sysctl documentation and from `misc/ss.c` in iproute2 6.19.0. They were verified in an Ubuntu 26.04.1 container with iproute2 6.19.0 on an x86_64 host kernel `6.6.87.2-microsoft-standard-WSL2`, as uid 1000 beside a root-owned TCP and UDP listener. That kernel reported `kernel.pid_max` as the bytes `99999` and a line feed, in a regular root-owned mode-644 file on procfs, so its largest PID is 99998.

- Against the parser before this change, the native regression failed on both Python versions: owner PIDs 99999 and 100000, which that kernel does not allocate, were accepted.
- With this change, on the real sysctl, an inventory row with owner PID 99998 was accepted and rows with owner PID 99999, 100000 and 4194304 made observation unavailable.
- The real unprivileged observation attributed the observer's own listener to its real PID, reported the root-owned TCP and UDP ports as `-1`, and `preflight_scope` returned `UNKNOWN_PORT_LISTENER` with observed PID `-1` for the root-owned port.
- With the real `ss` inventory and the evidence replaced by empty, unterminated, unreadable or out-of-range (300 and 4194305) evidence, observing a free port raised `local port observation unavailable` instead of reporting it free.
- A symbolic link as the final path component, a directory, an oversized file, an empty file and a missing path in place of the evidence file each made observation unavailable. A symbolic link above the final component was not part of that probe; see "Linux PID ceiling attestation order and path trust" below.
- The full suite passed with the 235 tests that existed at that commit and the expected 56 Windows-only skips on Python 3.11.15 and 3.14.4.

Limits of that verification: a real listener with a PID above the ceiling cannot be produced without lowering `kernel.pid_max` on the shared host kernel, so the rejection is exercised with synthetic `ss` rows against the real sysctl, not end to end. No 32-bit kernel, `CONFIG_BASE_SMALL` kernel or kernel with per-namespace `pid_max` was available; those are covered by mocked evidence and source reading only. A container on a development host is regression evidence only, not candidate-bound native acceptance.

### Linux PID ceiling evidence window

`kernel.pid_max` can be written while `ss` is running, and no interface reads it atomically with the socket inventory: `ss` scans `/proc` for owners and reads the sockets from the kernel as separate steps of its own, and the sysctl is a third, independent read. A ceiling read only before the capture can therefore be lowered while the capture is in progress and still be applied to it. The adapter does not rely on a single read. For each observation it performs, in this order:

1. a strict read of `/proc/sys/kernel/pid_max`, with every rule of the previous section; if it fails, `ss` is not started;
2. the `ss` capture;
3. a second strict read, a fresh open of the same fixed path with the same rules, as soon as `ss` returns and before any byte of the capture is interpreted;
4. only if both reads produced the same value, validation of the capture and of every owner PID against that value minus one.

If the two values differ, in either direction and by any amount, Linux port observation is unavailable. The adapter does not fall back to the earlier value, the later value or the lower of the two, and it does not retry: a later observation starts again with its own two reads. A difference blocks even when every owner in the capture would be valid under both values and even when the inventory is empty. The second read is an additional requirement and never a substitute: a capture that timed out, could not be started, exited non-zero, wrote a diagnostic, was not bytes, was not valid UTF-8 or contained a malformed row is unavailable whatever the second read returns, and a second read that succeeds does not repair a first read that failed.

What an accepted observation establishes is exactly this: the kernel reported one `pid_max` value before `ss` was started and the same value after `ss` returned, and every owner PID that was accepted is from 1 to that value minus one. It establishes nothing stronger:

- **The two reads are not atomic with the capture.** A value that was changed and restored between the two reads is not detected. Such an excursion cannot make the adapter accept a PID at or above the value reported on both sides, because that value is the only bound applied. If the value was raised in between and a process that received a higher PID visibly owns a listener, its owner evidence exceeds the bound and observation is unavailable. If it was lowered in between, an accepted PID may have been at or above the limit in force at some instant inside the window, but it is below the limit the kernel reported on both sides of the capture, and lowering `kernel.pid_max` never removes a process that already holds a PID.
- **The window ends at the second read.** A change after it is outside the observation, as a listener that binds or exits after `ss` returned is. Interpreting the capture reads no further kernel state, so the time it takes adds nothing to the window in which the capture was produced. Every observation describes a moment that has passed, and admission must treat it that way.
- **The reads are separate opens of one path.** Each open resolves `/proc`, `/proc/sys` and `/proc/sys/kernel` afresh and refuses a symbolic link only as the final component. The adapter does not verify that both reached the same procfs instance. A different `/proc` mounted between them is covered only so far as it reports a different value or fails the reader's rules; the trust root remains the procfs mounted at `/proc`, as described above.
- **The window is bounded, not zero.** `ss` runs under a five-second timeout. Between the first read and the start of `ss` the adapter only locates the `ss` executable, and between the return of `ss` and the second read it does nothing.

This was verified in the same Ubuntu 26.04.1 container, iproute2 6.19.0 on host kernel `6.6.87.2-microsoft-standard-WSL2` with `kernel.pid_max` 99999, as uid 1000 beside a root-owned TCP and UDP listener:

- Against the adapter before this change, the regressions failed on Python 3.11.15 and 3.14.4. With the value 99999 before the capture and 32768 after it, an inventory row with owner PID 40000 was attributed to PID 40000. With evidence that became lower, higher, malformed, out of range or unreadable once `ss` was running, attributed, owner-invisible and empty inventories were returned as valid and an empty one admitted a scope. That adapter made no second read: the recorded order was the sysctl, then `ss`.
- With this change, a real observation using the real sysctl and the real `ss` recorded the order sysctl, `ss` started, `ss` returned, sysctl; attributed the observer's own listener to its real PID; reported the root-owned TCP and UDP ports as `-1`; and `preflight_scope` returned `UNKNOWN_PORT_LISTENER` with observed PID `-1` for the root-owned port and admitted a free one.
- With the real `ss` and the real reader pointed at a stand-in evidence file that was changed while `ss` was running, a file lowered, raised, emptied or removed during the capture made the observation of a free port raise `local port observation unavailable`, and a file rewritten with the same bytes left it reported free.
- With the real reader on a real filesystem and a synthetic inventory, a stand-in file that during the capture was lowered, lowered by one, raised, emptied, left unterminated, made oversized, set out of range, removed, replaced by a directory or replaced, as the final path component, by a symbolic link to a file holding the same value each made observation unavailable.
- The full suite passed with 245 tests and the expected 56 Windows-only skips on Python 3.11.15 and 3.14.4, both with and without the root-owned listener.

Limits of that verification: the running kernel's own `kernel.pid_max` was never written, because it is shared by the whole host, so a change to the real sysctl during a real capture was not produced. The change is exercised through the real reader on a stand-in file and through mocked evidence, and the real sysctl is exercised only while stable. A change that is restored between the two reads is not detected and no test claims that it is. A container on a development host is regression evidence only, not candidate-bound native acceptance.

### Linux PID ceiling attestation order and path trust

The fourth independent review of this patch found two claims that the sections above made and did not establish. Neither changed what the adapter does: `src/obveri/preflight.py` differs from the reviewed commit `f59199d` only in the docstring of the evidence reader.

**Path trust.** Earlier text said the evidence must not be "reached through a symbolic link". That was wider than what the reader does. `os.open(path, O_RDONLY | O_NOFOLLOW)` refuses a symbolic link only as the final path component. The sections above now say exactly that and state the rest as an assumption. A native test pins both halves with the real reader on a real filesystem: pointed at a path whose final component is a symbolic link, the reader fails with `ELOOP` and observation is unavailable; pointed at a path whose parent directory is a symbolic link, the reader follows it, returns the bytes it finds and the observation is accepted. The second half records a limit and is not a protection.

**Order.** The earlier regression recorded the evidence reads and the `ss` call and nothing else, so it showed a second read after `ss` returned and did not show that the read came before the capture was interpreted. `LinuxPidCeilingOrderTests` in `tests/test_port_observer.py` wraps the observer's own steps without replacing them: the real ceiling validation, the real `_native_lines`, the real row match, the real endpoint parser and the real owner parser all run, and each records that it ran. Only the `kernel.pid_max` bytes and the `ss` process are synthetic. For an empty capture, an owner-invisible row, an attributed row and both rows together, the recorded steps are exactly:

```text
pid_max read, pid_max attested
ss started, ss returned
pid_max read, pid_max attested
_native_lines entered, _native_lines returned
for each row: row matched, endpoint parsed, endpoint parsed[, owner cell parsed]
```

When the value the second read reports is different, the record ends at the second `pid_max attested`; when the second read is malformed or unreadable, it ends at the second `pid_max read`. In both cases `_native_lines` is not entered and no row, endpoint or owner cell is looked at, for every one of those captures, each of which is valid under the earlier value and under the later one.

Because the reviewed code already had this order, the new tests pass against the `f59199d` source and cannot be shown RED against it. Sensitivity is shown instead with five deliberately wrong copies of the observer. The suite compiles each from the production source with one exact textual change and judges it with the same four checks that the production class passes: `order` (the steps above), `refusal` (a refused capture is never interpreted), `ceiling` (a differing pair of values is never resolved to the later or the lower one) and `empty` (an empty capture is refused when the second read differs or fails). A control copy compiled the same way with nothing replaced passes all four.

| Wrong copy | Checks that fail | What the copy was observed to do | Test file of `f59199d` against the same change |
| --- | --- | --- | --- |
| Second read moved after `_native_lines` | `order`, `refusal` | Recorded `ss returned`, `_native_lines entered`, `_native_lines returned`, then the second `pid_max read`; it decoded a capture and then refused it | Passed on every interpreter, 71 tests and no failure: this change was invisible |
| Second read moved after owner parsing | `order`, `refusal` | Recorded the second `pid_max read` after the last `owner cell parsed`; it matched rows and parsed endpoints and owners of a capture and then refused it | 1 test failed, on a read count and not on order: `test_linux_pid_max_is_attested_again_for_every_observation` counted 6 reads instead of 8, because a rejected owner ended two observations before their second read |
| Later value used alone | `refusal`, `ceiling`, `empty` | With 32768 before the capture and 99999 after it, attributed a listener to PID 40000 and reported an empty capture as free ports | 4 tests failed on Windows and 5 in the container, where a native test ran as well |
| Lower value used alone | `refusal`, `ceiling`, `empty` | With 99999 and 32768 in either order, attributed a listener to PID 123; refused PID 40000 | 3 tests failed on Windows and 4 in the container |
| Second read skipped on empty output | `order`, `refusal`, `empty` | For an empty capture recorded no second read and reported every port free, including when the evidence had been lowered, emptied or made unreadable during the capture | 4 tests failed |

Each row of the table is asserted by the suite: the set of failing checks and the observed behavior are exact expectations, so a wrong copy that started to pass a check, or a check that stopped noticing it, fails the suite. The last column was produced outside the suite by applying each change to the `f59199d` source and to the current source in a temporary tree and running the `f59199d` test file and the current one against it. The results for the two sources were identical. Against the current test file the direct production tests that failed for the two moved reads were `test_linux_second_pid_max_attestation_precedes_capture_interpretation` and `test_linux_refused_capture_is_never_interpreted`, the first reporting the steps `_native_lines entered` and `_native_lines returned` where the second `pid_max read` and `pid_max attested` were expected, and in the container also the native `test_real_capture_is_interpreted_only_after_the_second_real_sysctl_read`, which uses the real `ss`. In those runs the wrong-copy tests themselves also failed, as designed, because the text they replace was no longer in the source they were given.

This was verified on Windows 11 with Python 3.11.15 and 3.14.6 and in the same Ubuntu 26.04.1 container as above, iproute2 6.19.0 on host kernel `6.6.87.2-microsoft-standard-WSL2` with `kernel.pid_max` 99999, as uid 1000, on Python 3.11.15 and 3.14.4:

- The full suite passed with 257 tests: 13 skips on Windows and the expected 56 Windows-only skips in the container, both with and without a root-owned TCP and UDP listener.
- A real observation using the real sysctl, the real `ss` and a real listener recorded the sysctl, `ss` started, `ss` returned, the sysctl, `_native_lines`, and after that only owner parsing.
- The wrong-copy tests in the suite passed on all four interpreters. The run outside the suite gave the same result on both Python versions of each platform; the two platforms differ only in the native tests, which are skipped on Windows.

Limits of that verification: the five wrong copies are five named mistakes and not a mutation sweep of the adapter, and they are built by exact text replacement, so each replaced text must occur exactly once in the source; a change to those lines fails the wrong-copy tests until they are updated. Steps are recorded where the observer calls its own methods and `re.fullmatch`, which the Linux adapter calls only to match a row. The recorded order uses a synthetic `ss`, and the real one is covered by the native test in the previous bullet, which records fewer steps. No test resolves the evidence path component by component, because the adapter does not. A container on a development host is regression evidence only, not candidate-bound native acceptance.

## Evidence record

Create one record for each machine and candidate:

```text
platform:
os_version:
architecture:
python_version:
obveri_version:
git_commit:
candidate_sha256:
filesystem_type:
test_started_at_utc:
test_finished_at_utc:
result:
blockers:
```

Keep raw command output with the record. Redact usernames, home paths, hostnames and secrets before publishing it.

## Stage A: package and portable primitives

Run this stage on Windows, macOS and Linux.

### 1. Capture the environment

```bash
python3 --version
uv --version
git rev-parse HEAD
git status --short
```

Record the OS version and architecture using the native platform tools. Do not treat a container on one host OS as proof for a different host OS.

### 2. Build and install from the exact candidate

```bash
uv build
python3 -m venv .venv-obveri-smoke
```

Activate the environment using the shell's native command, then install the candidate wheel and run:

```bash
obveri --version
obveri --help
obveri-broker --help
```

The `obveri-broker` help command may load on macOS or Linux, but managed lifecycle actions remain unsupported until a POSIX runtime and transport exist.

### 3. Run the full repository suite

From a reviewed source checkout:

```bash
python -m unittest discover -s tests -v
```

Record every skip with its reason. A platform-specific test that was skipped is not a pass for that capability.

### 4. Exercise the portable registry workflow

Run the executable demo in an isolated temporary directory:

```bash
uv run python examples/phase0_demo.py --directory .tmp-obveri-demo
```

Remove `.tmp-obveri-demo` after recording the result. Do not point the demo at an existing project or authoritative registry.

Verify that it can:

- create and reopen the local registry;
- register exact project, worktree and candidate identity;
- record observation and reconciliation evidence;
- reject stale ownership authority;
- retain a valid audit/projection state after reopen.

The registry must live on a verified local filesystem. NFS, SMB, synced folders and other remote mounts are outside the authoritative boundary.

### 5. Exercise read-only process and port observation

Use an isolated local process and an unprivileged test port. Verify:

- a live process can be observed with stable identity fields;
- a missing process becomes `MISSING`, not `MATCH`;
- an unknown listener blocks the colliding scope without being killed;
- on Linux, a listener owned by a different user is reported as occupied with unknown ownership when the probe runs unprivileged;
- IPv4 and IPv6 behavior is recorded separately where the OS exposes both.

Do not run these probes against production processes or shared ports.

## Stage B: native lifecycle acceptance

This stage is mandatory before a new platform is called supported. It currently applies only to the Windows alpha; macOS and Linux need native implementations first.

macOS Stage B status: **NOT IMPLEMENTED**. Darwin M1 port-observation evidence does not change that status.

A platform implementation must pass all of the following with real OS APIs:

1. authenticated local transport and single-owner broker startup;
2. prepare/start ordering that prevents workload instructions before durable intent;
3. exact process identity and containment ownership;
4. parent plus multi-generation descendant cleanup;
5. declared-port release after closeout;
6. stale-owner fencing and candidate mismatch rejection;
7. exact request replay without duplicate spawn;
8. crash and restart recovery for every durable lifecycle boundary;
9. retry after observer, persistence and native handle/resource failures;
10. receipt tamper, replacement and deletion resistance during authority retirement;
11. PID reuse and process-exit behavior;
12. reboot-boundary behavior;
13. no leaked processes, descriptors, sockets, locks or containment handles after success and injected failure.

### Windows terminal-interrupt verification

Windows interrupt acceptance is split by terminal path; a pass on one path is not evidence for another.

- **Direct console:** `NativeRunTests.test_ctrl_c_child_handler_and_ignorer_both_finish_verified` launches a fresh process group and sends `CTRL_C_EVENT` with the Windows console API contract.
- **ConPTY:** `NativeRunTests.test_conpty_ctrl_c_reaps_ignoring_descendant_and_releases_port` pins `PYWINPTY_BACKEND=0`, captures the backend value resolved into pywinpty's native PTY constructor and requires `Backend.ConPTY`; it then writes the terminal interrupt byte and requires exit 130, one valid interrupted terminal event, verified descendant cleanup, a bindable declared port and no traceback, `KeyboardInterrupt` or assertion text. `pywinpty` is a Windows-only development dependency; it is not installed with the Obveri runtime package.
- **MSYS PTY:** exercise an interactive Git Bash terminal separately. Record `MSYSTEM`, `TERM` and `tty`; wait for the managed workload to report readiness; send a real terminal `Ctrl+C`; then require wrapper exit 130 and validate the authoritative JSONL. The raw terminal stream may wrap long JSON and is not the authority.

Run the automated paths from the locked environment:

```bash
uv sync --locked
uv run --no-sync python -m unittest discover -s tests -p test_run_command.py -k test_ctrl_c_child_handler_and_ignorer_both_finish_verified -v
uv run --no-sync python -m unittest discover -s tests -p test_run_command.py -k test_conpty_ctrl_c_reaps_ignoring_descendant_and_releases_port -v
```

For the MSYS path, retain the raw terminal transcript and the unmodified locator, JSONL and receipt. The record must show `MINGW32` or `MINGW64`, a terminal type and a non-empty `tty`; redirected stdin is not MSYS PTY evidence. Validate all three event documents against the event schema and require exactly `initialized`, `started`, `completed`, with the terminal document reporting `outcome=interrupted`, `termination_reason=user_interrupt`, `cleanup_verified=true` and `error=null`. Observe the recorded workload PID after closeout and require it to be absent. Search the raw transcript for `Traceback` and `AssertionError`; either is a failure even if the authoritative event is valid.

## Platform-specific containment expectations

### Windows

Use private Job Objects with checked handle ownership, zero-active-process accounting and atomic creation-time membership through `PROC_THREAD_ATTRIBUTE_JOB_LIST`. Exercise both attached and non-attached `STARTUPINFOEXW` paths, including attribute-construction faults and failures after native process creation. This containment path requires Windows 10 or Windows Server 2016 and later; an unsupported host must fail closed and must not fall back to post-creation assignment.

### macOS

A POSIX process group alone cannot prove containment against daemonization or deliberate escape. The implementation must either declare that weaker assurance explicitly or use an appropriate launchd-backed adapter for stronger ownership and cleanup.

### Linux

Prefer cgroup v2 plus pidfd where available. A process-group fallback must declare weaker assurance and must not be presented as equivalent to cgroup containment.

## Promotion decision

For each platform, publish:

- candidate digest and artifact hashes;
- exact commands and raw results;
- passed, failed and skipped tests;
- containment assurance level;
- known kernel, filesystem or permission limits;
- reviewer decision.

Only then update the README support matrix from `On-device verification required` or `Planned` to `Supported`.
