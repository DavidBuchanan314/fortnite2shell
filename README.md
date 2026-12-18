# fortnite2shell

I'm mostly publishing this because it's amusing. The practical impact is low, but the vuln is real (like most \*2shells I guess...)

**TL;DR:** If you have EACv2 installed on Linux (as required by fortnite), and your system trusts a compromised CA (e.g. eMudhra), then **any unprivileged user on your system can elevate to root**. Mitigate by updating your cert stores via your distro's package manager (which you should have done by now in any case).

<img width="1308" height="748" alt="img" src="https://github.com/user-attachments/assets/fddcc65d-5615-486f-9a54-0585171343d0" />

Analysis performed against `easyanticheat_eos` `v0.1.7`, per `.note.eac.version`.

```
$ sha256sum /usr/local/bin/easyanticheat_eos
cd3e377de890605bc46a3b5c3f30df65a1c0b460b6158534760443b3513dca73  /usr/local/bin/easyanticheat_eos
```

The Linux EACv2 systemd service (`easyanticheat_eos.service`) runs as root. The service does very little, until a game starts up and sends it a signed `.so` module over a unix socket. This `.so` is where the bulk of the anti-cheat logic lives, including [eac-ebpf](https://github.com/EpicGames/eac-ebpf).

The code-signing leaf certificate must have `C=US` and `CN=` one of `EasyAntiCheat Oy`, `Epic Games Inc.`, `Epic Games, Inc`, `Epic Games, Inc.`, `Epic Games Inc.`, plus the code-signing EKU bit.

The leaf cert can chain to *any* root in your system's trust store, since verification is performed with `X509_PURPOSE_ANY` (i.e. the intermediates and root don't even have to be code-signing CAs!)

The following trust store paths are checked, in order (it uses the first one it finds):

```
/etc/ssl/certs/ca-certificates.crt
/etc/pki/tls/certs/ca-bundle.crt
/etc/ssl/certs/ca-bundle.crt
/etc/ssl/ca-bundle.pem
/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
/etc/ssl/cert.pem
```

If there are any compromised certs in your system's trust store, this becomes an LPE vector, since an attacker can sign their own malicious `.so`. `fortnite2shell.py` implements this.

Anyone who hasn't updated their packages in the last few months is vulnerable, due to the eMudhra compromise.

Even with an updated cert store, I think the design is fragile - eMudhra is not the first compromised CA and it will not be the last. Relying on PKI here is an unnecessary risk, especially without certificate transparency and revocation checks.

My recommendation is that Epic should pin a CA (or just a leaf cert) that's under their own exclusive control. Trusting non-codesigning CAs for codesigning purposes is also an unnecessary risk, so don't do that either.

## Steps to Reproduce

1. Install Fedora Workstation 44 on EACv2-compatible hardware. v44 is important because the base system still trusts eMudhra. I disconnected network during installation to make sure it didn't install any updates (idk if this was actually necessary).

2. Install the [Epic Games Launcher](https://launcher.epicgames.com/) (I used their .AppImage version)

3. Follow Epic's own [instructions](https://www.easy.ac/support/articles#linux-setup) to configure your system for EACv2

4. Install and launch Fortnite at least once, then exit the game.

5. Install the `python3-cryptography` package and then:

```
$ python3 fortnite2shell.py
Service version: v1.7.0
Sending signed module...
Sending pty fd...
Waiting for shell...
sh-5.3# id
uid=0(root) gid=0(root) groups=0(root) context=system_u:system_r:unconfined_service_t:s0
```
