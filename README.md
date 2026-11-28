# PwnProbe

**An automatic flag-recovery tool for Linux CTF pwn challenges.** Point it at a
local ELF or a remote `host:port`, and it inspects the binary, probes its
behavior, picks a strategy, and recovers the flag — reporting the exact,
reproducible payload that produced it.

It never bluffs: a flag counts only when it is disclosed in the output *and*
absent from the input that produced it. A crash is never reported as a solve.

```sh
go build -o bin/pwnprobe ./cmd/pwnprobe       # Go 1.23+, no third-party deps

bin/pwnprobe solve ./target                    # local: analyze + exploit
bin/pwnprobe solve --remote host:1337 ./copy   # remote over TCP (local copy for analysis)
```

## What it solves

Give it a vulnerable binary and it tries the applicable techniques, stopping at
the first that yields a real flag:

- **Format strings** — stack/positional leaks (reassembled from pointer dumps),
  GOT overwrite, and write-to-saved-return (defeats full RELRO).
- **Stack overflows** — ret2win, canary-bypass (live leak), ret2plt,
  ret2syscall `execve`, two-arg ret2win, and a multi-call ROP chain planner.
- **Leak-driven, ASLR-safe** (leak + exploit in one connection) — ret2libc,
  executable-stack shellcode.
- **PIE** — partial-overwrite without a leak, plus composed **leak→rebase**
  chains that turn a format-string leak into a PIE-base ret2win or a libc-gadget
  ret2libc.
- **Heap & arrays** — menu-driven use-after-free (function-pointer overwrite),
  and out-of-bounds index into a function-pointer table — overwrite an entry and
  call through it (the `last_call` shape): non-PIE directly, PIE by first leaking
  the base through an OOB read, or via a libc one-gadget when there is no in-binary
  win (needs the external `one_gadget` tool).
- **Logic puzzles** — symbolic execution of password/argv/stdin checks (optional
  [angr](https://angr.io); skipped if absent).

Run `pwnprobe strategies` for the full list, or see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for how they fit together.

## Commands

```sh
pwnprobe inspect ./target        # static ELF facts (arch, protections, gadgets, symbols)
pwnprobe detect ./target         # format-string / crash behavior probes
pwnprobe analyze ./target        # static recon + candidate plans, no execution
pwnprobe solve ./target          # analyze, then exploit and recover the flag
pwnprobe solve --plan-only ./t   # show the plans without running the target
pwnprobe assisted ./target       # preview the plan; --approve to execute
pwnprobe interactive ./target    # REPL over the engine
pwnprobe solve --save run.json ./target   # persist the run as a workspace
```

Useful flags: `--timeout` (per-run deadline, max 1 min), `--flag-pattern` (regexp
for the flag shape), `--json` (structured output), `--remote host:port`,
`--libc /path/to/target/libc.so.6` (remote ret2libc with a different libc).

## Platform

Static **inspection** runs anywhere Go does. **Execution, detection, and solving
require Linux** (x86-64) — on Windows, build for Linux and run under WSL. Unit
tests are platform-independent:

```sh
go test ./...
```

## Safety

The runner uses disposable working dirs, a sanitized environment, process-group
cleanup, per-run deadlines, and 1 MiB input/output caps. **It is not a security
sandbox** — it does not restrict filesystem, network, memory, or process count,
and it says so: `--isolation sandbox|container` is *rejected* rather than run
with weaker isolation than asked. Run untrusted targets in a VM or container.
Target output and saved workspaces are treated as untrusted data. Full
verification contract and security boundaries: [`docs/RELEASE.md`](docs/RELEASE.md).

## Benchmarks

The end-to-end solve suite (challenge sources, build recipes, manifests, results)
lives in its own repo so PwnProbe can be cloned on its own:
[**MoriartyPuth/PwnProbe-benchmarks**](https://github.com/MoriartyPuth/PwnProbe-benchmarks).
The baseline solves **18/18 labs** — every strategy — on Ubuntu 24.04 / glibc
2.39, plus the real ROP Emporium `ret2win`/`split`/`callme` binaries.

## License

MIT. An independent Go rebuild inspired by
[PwnPasi](https://github.com/heimao-box/pwnpasi).
