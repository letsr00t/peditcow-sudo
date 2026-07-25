# pedit-cow (CVE-2026-46331) — sudo variant

Reproduction harness for **pedit COW** — a `net/sched` `act_pedit` partial
copy-on-write page-cache write in the Linux kernel, turned into unprivileged
local root. **This version targets `sudo` instead of `su`.**

The exploit and primitive are by
[sgkdev](https://github.com/sgkdev/packet_edit_meme); this directory vendors
that PoC with modifications to target `/usr/bin/sudo`.

> [!WARNING]
> Authorized testing only. Do not run this against systems you do not own or
> have explicit written permission to test.

## What it is

`tcf_pedit_act()` validates the writable copy-on-write range once, before the
per-key offsets are resolved. A first NETWORK pedit key inflates the IP IHL so a
later TCP key resolves past that stale range — into the page-cache page that
`sendfile()` placed in the egress skb. The exploit overwrites the cached ELF
entry of setuid-root `/usr/bin/sudo` with `setgid(0)+setuid(0)+execve("/bin/sh")`
shellcode; invoking `sudo` then yields root from the poisoned cached page.

The shellcode runs BEFORE sudo's authentication checks, so no password is required.

Bug span: v5.18 (culprit `899ee91156e5`) up to the fix in v7.1-rc7. CAP_NET_ADMIN
for the primitive is obtained unprivileged via `unshare(CLONE_NEWUSER|CLONE_NEWNET)`.

## Files

| File | Description |
| --- | --- |
| `packet_edit_meme.c` | sgkdev's exploit, modified to target sudo. |
| `pedit_primitive.c` / `.h` | the page-cache overwrite primitive (vendored). |
| `peditcow_sudo` | pre-compiled static binary (x86_64). |
| `env.yaml` | environment manifest: target kernel, modules, build, run, expect. |

## Build

```bash
# Requires gcc with static linking support:
gcc -O2 -Wall -static -o peditcow_sudo packet_edit_meme.c pedit_primitive.c
```

## Run

```bash
# As an unprivileged user (not root):
./peditcow_sudo

# On success, you get a root shell:
# [*] target /usr/bin/sudo as uid 1000; entry at file offset 0x...
# [+] sudo entry overwritten; exec'ing sudo -> interactive root shell
# #
```

## Requirements

- Kernel v5.18 to v7.1-rc6 (vulnerable window)
- `kernel.unprivileged_userns_clone=1` or `kernel.apparmor_restrict_unprivileged_userns=0`
- Setuid-root sudo binary (check: `ls -la /usr/bin/sudo`)
- On AppArmor-restricted Ubuntu, pass `--ubuntu` to transition through a userns-permitting profile

## Detection

The principle that runs through this whole page-cache-write family: you don't
catch a kernel LPE by chasing the root shell at the end of it — you catch the
one abnormal operation the exploit cannot avoid performing.

PEdit-CoW sits at the other end of that scale: the operation its primitive
depends on is itself privileged and uncommon, which is exactly the kind of thing
an eBPF sensor can key on cleanly.

## Credits

Exploit and page-cache-write primitive:
[sgkdev/packet_edit_meme](https://github.com/sgkdev/packet_edit_meme). The
underlying `act_pedit` bug was fixed upstream (mainline `v7.1-rc7`).
