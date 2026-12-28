# Mount

The `mount` subcommand exposes a remote NFS export as a local FUSE filesystem. Once mounted, the export is accessible through standard Unix tools (`ls`, `cat`, `find`, `grep`, `cp`, `file`, `strings`, etc.) without a kernel NFS client or any NFS-specific tooling. The FUSE layer is generic over NFS version and provides auto-credential escalation, attribute caching, and full SUID/device passthrough for security testing.

!!! note "Linux only, nothing to install"
    `mount` is built into every Linux binary, the static musl one included. It speaks the FUSE protocol to the kernel itself, so there is no libfuse to install. Run as root it needs nothing else; run as any other user it needs the `fusermount3` helper from the `fuse3` package. The macOS and Windows binaries do not have `mount`.

## Usage

```
nfswolf mount <target>[:/export] <mountpoint> [options]
```

The mountpoint must already exist and be a directory.

??? example "Basic mount and exploration"

    ```bash
    # Create a mountpoint
    mkdir -p /mnt/nfs

    # Mount the remote export
    nfswolf mount 10.0.0.5:/srv/nfs /mnt/nfs

    # Use standard tools
    ls -la /mnt/nfs/
    cat /mnt/nfs/etc/passwd
    find /mnt/nfs -name "*.conf" -exec grep -l password {} \;
    file /mnt/nfs/usr/bin/*
    strings /mnt/nfs/var/lib/mysql/ibdata1 | grep -i password

    # Unmount when done
    fusermount3 -u /mnt/nfs
    ```

## Options

### Target

| Flag | Description |
|------|-------------|
| `-e`, `--export PATH` | Export path (alternative to `host:/export` syntax) |
| `--handle HEX` | Mount from a raw file handle (bypasses MOUNT RPC) |

### Behavior

| Flag | Description |
|------|-------------|
| `--nfs-version VER` | NFS protocol version: `2`, `3`, `4` (NFSv4.0), `4.1` or `4.2`. Auto-detected if omitted. |
| `--allow-write` | Enable write operations (default: read-only mount) |
| `--hide` | Immediately unmount from the server after capturing the handle (stealth). The local FUSE mount remains active. Rejected with `--handle`; no effect over NFSv4, which sends no MOUNT. |

## Features

### Version-neutral operation

The FUSE adapter works with NFSv2, NFSv3, and NFSv4 through the same `ShellOps` trait that powers the interactive shell. Version detection follows the same probe sequence as the shell (v3, then v2, then v4.0, then v4.1) when `--nfs-version` is omitted, with each probe bounded by `--timeout` (default 2000 ms). With `--skip-rpc`, the portmapper is never contacted: v3 and v2 are probed with an RPC NULL on the NFS port, then v4. `--skip-mountd` does not apply to `mount`; use `--handle` or `--nfs-version 4` to keep it away from MOUNT.

```bash
# Auto-detect (default)
nfswolf mount 10.0.0.5:/srv /mnt/nfs

# Force NFSv4
nfswolf mount 10.0.0.5:/srv /mnt/nfs --nfs-version 4

# Force NFSv2
nfswolf mount 10.0.0.5:/srv /mnt/nfs --nfs-version 2
```

### Auto-credential escalation

Every FUSE callback that returns `EACCES` or `EPERM` triggers the same credential escalation ladder the interactive shell uses. The resolved identity (UID, GID and supplementary groups) is cached per inode, so subsequent accesses to the same file skip the search. This means `cat /mnt/nfs/etc/shadow` will automatically try root credentials if the initial UID cannot read the file.

### Server-side symlink resolution

When a LOOKUP lands on a symlink, the FUSE layer issues READLINK and re-resolves the target relative to the parent (or the FUSE root for absolute paths). The local kernel never sees the underlying symlink, so `cd /mnt/nfs/link` enters the server-side target transparently. A depth cap prevents symlink loops. The one exception is a link you create through the mount: `ln -s` gets the link itself back, because the kernel refuses any other answer, and it resolves server-side again once that entry expires.

### SUID and device passthrough

Run as root, the mount has SUID and device passthrough enabled (`MountOption::Suid`, `MountOption::Dev`). This is intentional for security testing: it makes SUID binaries and device nodes on the NFS export functional through the local mount, matching the behavior that findings F-4.2 and F-4.3 describe. With `--allow-write`, `mknod` through the mount creates character and block devices, FIFOs and sockets on the server over NFSv3 (MKNOD) and NFSv4 (CREATE); NFSv2 has no MKNOD. A mount made by any other user is always `nosuid,nodev`: the `fusermount3` helper enforces that for every unprivileged mount.

!!! danger "Security testing only"
    SUID/device passthrough means programs on the remote export can execute with elevated privileges on your local machine. Only mount exports from controlled test environments.

### No local permission checks

The mount does not use the kernel's `default_permissions` option, so the local kernel checks no file modes: every request reaches nfswolf, and the server decides, with the credential ladder supplying the identity. `ls -l` shows the modes and owners exactly as the server reports them. A file the local user could never open by its mode bits, such as a root-owned `0600` file or one with mode `000`, is readable whenever some identity on the ladder can read it.

### Running as a non-root user

`nfswolf mount` works without root. The differences are set by the kernel and the `fusermount3` helper, not by nfswolf:

| | As root | As any other user |
|---|---|---|
| How it mounts | `mount(2)` directly | setuid `fusermount3` (package `fuse3`) |
| Who can use the mount | every local user | the mounting user only |
| SUID and device passthrough | on | off (`nosuid,nodev`) |
| Credential ladder | yes | yes |
| Exports that require a privileged source port (the knfsd default, `secure`) | yes | only with `CAP_NET_BIND_SERVICE` on the binary |

The mountpoint must belong to the mounting user. For exports that insist on a source port below 1024, grant the binary the capability once: `sudo setcap cap_net_bind_service+ep "$(command -v nfswolf)"`.

!!! warning "A root-run mount is open to every local user"
    Every local account can read, and with `--allow-write` change, whatever the credential ladder can reach on the export. Mount as root only on a machine you do not share.

### Stealth unmount

The `--hide` flag tells the server to forget this client's mount immediately after the handle is captured. The local FUSE mount continues to work because file handles are bearer tokens -- once obtained, the handle works without an active MOUNT session. The server's `showmount` output will not list this client.

```bash
nfswolf mount 10.0.0.5:/srv /mnt/nfs --hide
```

### Daemonization

The FUSE handler detaches from the terminal after the mount is established, just like `mount(8)`. The mount survives the operator's shell exiting. Always unmount manually when done.

## Handle-based mount

When portmapper or mountd is firewalled, you can mount using a raw file handle obtained from `nfswolf escape` or `nfswolf brute-handle`:

```bash
nfswolf mount 10.0.0.5 /mnt/nfs --handle 01000007020000020000000001000000...
```

This connects directly to the NFS data port (2049 by default) without any MOUNT RPC, bypassing export ACL checks entirely.

## Cleanup

Always unmount the FUSE filesystem when done:

```bash
fusermount3 -u /mnt/nfs

# As root, plain umount works too and needs no helper
umount /mnt/nfs
```

After a SIGKILL or hard crash of the daemon process, the kernel may leave the mount in a `Transport endpoint is not connected` state. The same unmount command clears it.

## Limitations

| Limitation | Details |
|------------|---------|
| **Linux only** | `mount` is compiled for Linux. The macOS and Windows binaries have every other subcommand. |
| **Non-root mounts are private** | A mount made by a non-root user goes through the setuid `fusermount3` helper (package `fuse3`), is usable only by that user (not even root can read it) and is `nosuid,nodev`. See [Running as a non-root user](#running-as-a-non-root-user). |
| **Attribute cache TTL** | Attributes are cached for 1 second. Rapidly changing files on the server may show stale metadata briefly. |
| **Read-only by default** | Write operations require `--allow-write`. Without it, all mutating FUSE operations return `EACCES`. |

## See also

- [Shell](shell.md) -- Interactive shell for NFS exploration when you need per-command control
- [Shell Commands](shell-commands.md) -- Complete command reference for the interactive shell
- [Escape](escape.md) -- Obtain filesystem root handles for `--handle` mounts
- [Global Options](global-options.md) -- Proxy, stealth, credential, and port options
