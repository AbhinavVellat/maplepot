# Deployment and server hardening

This document describes how the MaplePot sensor host was provisioned and hardened
before any honeypot code was exposed to the internet, and why each step was taken.

> Real values (public IP, admin SSH port, hostname, account names) are deliberately
> left out of this repository. Placeholders such as `<ADMIN_PORT>` are used instead.
> Publishing them would let anyone link the live sensor back to this project.

## Target end state

```
                 Cloud firewall         Host firewall
Internet  ──►  (provider Security  ──►  (iptables)  ──►  port 22          ──► honeypot (fake shell, logs everything)
                List)                                    port <ADMIN_PORT> ──► real SSH (key-only, no root)
```

Attack bots expect SSH on port 22, so the honeypot takes port 22 and the real
administrative login moves to a random high port that only accepts a key.

## 1. Host

| Choice | Value | Reason |
|---|---|---|
| Provider | Oracle Cloud Infrastructure, Always Free tier | No ongoing cost; public IPv4 included |
| Region | UK | Close to the operator; low latency for administration |
| Shape | `VM.Standard.E2.1.Micro` (1 OCPU, 1 GB RAM, x86_64) | Always Free. Ampere A1 (ARM) was preferred but had no capacity in any availability domain |
| OS | Canonical Ubuntu 24.04 LTS (standard, not Minimal) | Long-term support; Minimal images lack common tools |
| Network | VCN with a public subnet and an Internet Gateway | The sensor must be reachable from the internet |

Account protections set up before creating anything: multi-factor authentication on the
cloud console, and a budget alert that fires at the first cent of spend.

## 2. Hardening steps

Every step that touched SSH or a firewall followed one rule: **keep the current
session open and test the change from a new connection before closing anything.**

### Step 1: Swap file (2 GB)
```bash
sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```
With 1 GB of RAM, a burst of attacker connections could trigger the kernel's
out-of-memory killer and take the honeypot offline. Swap trades speed for not crashing.
`chmod 600` matters because swap can contain copies of sensitive memory.

### Step 2: Automatic security updates
`unattended-upgrades` was confirmed enabled (`/etc/apt/apt.conf.d/20auto-upgrades`
has both values set to `"1"`). The host was fully updated and rebooted onto the new
kernel, because an installed-but-not-running kernel patch protects nothing.

### Step 3: SSH lockdown
`/etc/ssh/sshd_config.d/01-hardening.conf`:
```
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers ubuntu
MaxAuthTries 3
LoginGraceTime 20
X11Forwarding no
```
- Passwords are refused entirely, so password guessing (MITRE ATT&CK T1110) cannot succeed.
- The `01-` prefix matters: sshd uses the **first** value it reads for each setting, and
  files in `sshd_config.d/` are read alphabetically, ahead of the cloud image's `60-` file.
- `sudo sshd -t` validated the syntax before `systemctl reload ssh`.

### Step 4: Open the admin port in both firewalls
Traffic must pass two independent firewalls, and a port is reachable only if both allow it.

1. **Cloud Security List**: ingress rule, TCP, destination port `<ADMIN_PORT>`.
2. **Host iptables**: the image ships with a final `REJECT` rule, and iptables uses the first
   matching rule, so the new rule is *inserted above* it rather than appended:
   ```bash
   sudo iptables -L INPUT -n --line-numbers                      # find the REJECT line (N)
   sudo iptables -I INPUT N -p tcp -m state --state NEW --dport <ADMIN_PORT> -j ACCEPT
   sudo netfilter-persistent save
   ```
`ufw` is deliberately not used: the image manages iptables directly, and two tools
managing one firewall overwrite each other.

### Step 5: Move SSH to the admin port (make before break)
Ubuntu 24.04 uses systemd socket activation for SSH, so changing `Port` needs a
`daemon-reload` and a restart of `ssh.socket`. Restarting `sshd` alone is not enough.

1. Listen on **both** ports (`/etc/ssh/sshd_config.d/02-port.conf`: `Port 22` and `Port <ADMIN_PORT>`),
   then `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket`.
2. Confirm a login works on `<ADMIN_PORT>` from a new session.
3. Only then remove `Port 22`, reload, and confirm port 22 now returns *connection refused*.

The firewall rules for port 22 are intentionally kept, because the honeypot will listen there.

### Step 6: fail2ban on the admin port (planned)
Temporarily bans addresses that repeatedly fail authentication on the admin port.

## 3. Lessons learned

- **Check the running state, not the form.** Changing the availability domain in the console
  silently reset the shape to a paid default (`VM.Standard.E5.Flex`). It was only caught by
  checking the instance page after launch. The instance was terminated and rebuilt on an
  Always Free shape. From then on, the Review page and the instance page were checked every time.
- **Images are tied to CPU architecture.** ARM (Ampere) and x86 shapes need different builds of
  the same OS. Switching between them means rebuilding the instance, not editing it.
- **Free capacity is not guaranteed.** Always Free ARM capacity was exhausted in every
  availability domain in the region. The x86 micro shape was the fallback.
- **Sign-up fraud checks are strict.** Account creation failed repeatedly while a VPN was
  active; it succeeded on a normal connection.
