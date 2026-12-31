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
I wanted this project to cost nothing to run, so the sensor lives on **Oracle Cloud's
Always Free tier**, which includes a public IPv4 address at no charge. I picked a **UK region**
because that's where I am, and it keeps my admin sessions quick.\
My first choice was an **Ampere A1** (ARM) instance, which gives you far more memory for free.
In practice, every availability domain in the region was out of A1 capacity, so I fell back to
the **`VM.Standard.E2.1.Micro`**: 1 OCPU, 1 GB of RAM, x86_64. It's small, but that's plenty
for a honeypot and a lightweight SIEM, especially once swap is added (Step 1).\
For the OS I went with **Canonical Ubuntu 24.04 LTS**. I chose the standard image rather than
"Minimal", because Minimal strips out a lot of everyday tools and I'd only end up installing them again.
The instance sits in a **VCN with a public subnet and an Internet Gateway**. The whole point is
for strangers on the internet to be able to reach it.\
Before creating anything, I locked down the cloud account itself. I turned on **multi-factor
authentication** for the console and set a **budget alert that emails me at the first cent of
spend**. On a free-tier account, any cost at all means something is wrong.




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

### Step 6: fail2ban on the admin port
Key-only SSH already makes password guessing pointless, but anyone who finds the admin port
can still keep knocking. fail2ban adds a second layer: it watches the login attempts, and if
one address keeps failing, it blocks that address at the firewall for a while.
1. Install fail2ban, plus `python3-systemd` so it can read login events straight from the systemd journal:
```bash
sudo apt install -y fail2ban python3-systemd
```
2. Write the settings in `/etc/fail2ban/jail.local`. I keep them there rather than editing `jail.conf`, so package updates never overwrite them:
```
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true
port    = <ADMIN_PORT>
mode    = aggressive
```
3. Start it, and keep it running after reboots:
```bash
sudo systemctl enable fail2ban && sudo systemctl restart fail2ban
```
4. Check it's watching. You should see the `sshd` jail with `Currently banned: 0`. If it says the socket is missing, wait a few seconds and run it again, because the service takes a moment to start on the 1 GB machine:
```bash
sudo fail2ban-client status sshd
```
5. Confirm it can see logins. Your own recent `Accepted publickey` lines should appear. That's the same source fail2ban reads, so failed attempts will be picked up too:
```bash
sudo journalctl _COMM=sshd -n 5 --no-pager
```
Why the honeypot is unaffected: fail2ban only watches the real sshd. The honeypot on port 22
writes its own logs, so attackers there are never banned. Their activity is the data I'm collecting.
| Setting | What it does |
|---|---|
| `maxretry = 5` + `findtime = 10m` | Five failed attempts within ten minutes triggers a ban |
| `bantime = 1h` | The offending address is blocked by an iptables rule for one hour |
| `backend = systemd` | Reads sshd events from the journal instead of a log file |
| `port = <ADMIN_PORT>` | The ban covers the real admin port, not 22 |
| `mode = aggressive` | Also counts protocol-level failures, such as scanners that abort the key exchange |




## 3. Honeypot deployment
The honeypot was brought up in two phases: first tested where only the server itself could
reach it, then made permanent and pointed at port 22. It never runs as root.
```
Internet ──► port 22 ──(iptables redirect)──► port 2222 ──► sensor.service (user: sensor, sandboxed)
                                                              └─► /opt/sensor/logs/events.jsonl
Admin    ──► port <ADMIN_PORT> ──► real sshd (key-only, fail2ban)
```

### Step 1: Service account and folders
```bash
sudo apt install -y python3-venv git
sudo useradd --system --create-home --home-dir /opt/sensor --shell /usr/sbin/nologin sensor
sudo mkdir -p /opt/sensor/logs /opt/sensor/data
sudo chown -R sensor:sensor /opt/sensor
```
`sensor` has no password, no login shell and no sudo. If an attacker ever found a bug in the
honeypot, they would be stuck in an account that can do almost nothing.

### Step 2: Code, virtual environment and tests
```bash
sudo -u sensor git clone https://github.com/AbhinavVellat/maplepot.git /opt/sensor/app
sudo -u sensor python3 -m venv /opt/sensor/venv
sudo -u sensor /opt/sensor/venv/bin/pip install -r /opt/sensor/app/requirements.txt
sudo -u sensor bash -c 'cd /opt/sensor/app && /opt/sensor/venv/bin/python -m pytest -q'
```
A virtual environment is required, not optional: Ubuntu 24.04 blocks `pip` from installing into
the system Python (PEP 668). The full test suite was run on the server itself to prove the code
works on its Python 3.12 and 1 GB of RAM, not just on the development PC and in CI.

### Step 3: Host key and real host values
```bash
sudo -u sensor ssh-keygen -t ed25519 -f /opt/sensor/data/host_key -N "" -q
hostname; uname -r; uname -v; grep -m1 "model name" /proc/cpuinfo; grep "^VERSION=" /etc/os-release
```
The honeypot gets its own Ed25519 key, the same type a real Ubuntu server offers. The real
host values are copied so the fake shell's `uname -a` agrees with what scanners can see from outside.

### Step 4: Private settings file
The values go into `/opt/sensor/.env` (template: [`.env.example`](../.env.example)), locked with
`sudo chmod 600 /opt/sensor/.env`. They never enter the repository. Values with spaces or a leading
`#`, such as the kernel build string, must be quoted, or they are read as a comment and silently dropped.

### Step 5: Test where only the server can reach it
```bash
sudo -u sensor bash -c 'set -a; . /opt/sensor/.env; set +a; cd /opt/sensor/app && /opt/sensor/venv/bin/python -m honeypot.ssh_honeypot'
ssh -p 2222 root@127.0.0.1        # from a second session
```
Port 2222 is closed in both firewalls at this point, so only the server could connect. The login,
the real host values in `uname -a`, and the `logout` event in the log were all confirmed.

### Step 6: systemd service
```bash
sudo cp /opt/sensor/app/deploy/sensor.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now sensor
sudo systemctl kill sensor; sleep 7; systemctl is-active sensor     # proves it restarts itself
```
The unit ([`deploy/sensor.service`](../deploy/sensor.service)) starts the honeypot at boot, restarts
it if it stops, and adds a sandbox on top of the unprivileged user:
| Setting | What it protects against |
|---|---|
| `User=sensor` + `CapabilityBoundingSet=` | The process has no root powers at all |
| `ProtectSystem=strict` + `ReadWritePaths` | The disk is read-only except the log and key folders |
| `ProtectHome=yes` | The admin account's home folder and SSH keys are invisible to it |
| `NoNewPrivileges=yes` | It can never gain more rights, even through setuid programs |
| `MemoryMax=300M` + `TasksMax=200` | A connection flood cannot exhaust the server's memory or threads |

### Step 7: Go live with a firewall redirect
```bash
sudo iptables -L INPUT -n --line-numbers                      # find the REJECT line (N)
sudo iptables -I INPUT N -p tcp --dport 2222 -m conntrack --ctstate DNAT -j ACCEPT
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
sudo netfilter-persistent save
```
Ports below 1024 normally need root, so instead of giving the honeypot root, the firewall forwards
port 22 to 2222. The `ctstate DNAT` match only accepts traffic that arrived through that redirect:
a direct connection to 2222 is still rejected, even if the cloud Security List were ever opened by mistake.
The final check was a login from an outside PC to plain port 22, which appeared in the event log.
To take the honeypot off the internet at any time, delete the redirect:
```bash
sudo iptables -t nat -D PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
```

### Step 8: Log rotation
```bash
sudo cp /opt/sensor/app/deploy/logrotate-sensor /etc/logrotate.d/sensor
sudo logrotate -d /etc/logrotate.d/sensor                    # dry run, changes nothing
```
[`deploy/logrotate-sensor`](../deploy/logrotate-sensor) starts a new file daily and keeps 30 compressed
days, so attack traffic can never fill the disk. No `copytruncate` is needed, because the event
logger reopens the file for every event. `su sensor sensor` is required because the log folder
belongs to `sensor`, not root.




## 4. Lessons learned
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
- **Silent commands still need checking.** `useradd`, `mkdir` and `chown` print nothing on
  success, so each was confirmed with `id` and `ls` before moving on.
- **A moved SSH server changes the host key on port 22.** Clients that had connected before
  needed `ssh-keygen -R <PUBLIC_IP>` to forget the old fingerprint, while the admin port's entry,
  stored separately as `[IP]:port`, was unaffected.
