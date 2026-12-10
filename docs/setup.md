# Lab setup: Wazuh server and Ubuntu agent on Google Cloud

This note describes how the lab is built: one Wazuh all-in-one server, one Ubuntu victim enrolled as an agent and running Suricata, and one attacker VM, all in `asia-south1-a`.

## Design

- **No external IPs on VMs.** The organization policy `constraints/compute.vmExternalIpAccess` forbids external IP addresses on VM instances. All three VMs (`wazuh-server`, `lab-victim` and `lab-attacker`) are created with `--no-address`.
- **Outbound internet through Cloud NAT.** All three VMs reach package repositories through a Cloud Router (`lab-router`) and Cloud NAT gateway (`lab-nat`) in `asia-south1`. NAT allows outbound connections only. Nothing on the internet can open a connection to the VMs.
- **Access only through IAP.** Administrative SSH goes through Identity-Aware Proxy TCP forwarding (`gcloud compute ssh --tunnel-through-iap`). The only SSH firewall rule admits Google's IAP range. The default `default-allow-ssh` rule is deleted.
- **Auto-shutdown.** Each VM has a startup script that powers it off 300 minutes after boot. This limits cost if a session is left running.

## Versions and sizes

| Component | Value |
|---|---|
| Wazuh manager, indexer, dashboard | 4.14.11 (all-in-one, `wazuh-install.sh -a` from `packages.wazuh.com/4.14`) |
| Wazuh agent | 4.14.11-1 (same version as the manager) |
| OS image | Ubuntu 24.04 LTS (`ubuntu-2404-lts-amd64`, project `ubuntu-os-cloud`) |
| wazuh-server | e2-standard-4 (4 vCPU, 16 GB RAM), 60 GB pd-balanced boot disk |
| lab-victim | e2-small (2 vCPU shared, 2 GB RAM), 10 GB boot disk |

## Firewall rules (network `default`)

| Rule | Direction | Allows | Source |
|---|---|---|---|
| allow-ssh-iap | ingress | tcp:22 | 35.235.240.0/20 (IAP) |
| default-allow-internal | ingress | all | VPC internal range (agent traffic on 1514 and 1515 stays internal) |
| default-allow-icmp, default-allow-rdp | ingress | GCP defaults | GCP defaults |

No rule exposes 1514 or 1515 to the internet (any-source range).

## Commands

```bash
ZONE=asia-south1-a
REGION=asia-south1
gcloud config set project <PROJECT>

# IAP SSH rule, then Cloud Router and Cloud NAT for outbound traffic
gcloud compute firewall-rules create allow-ssh-iap --network=default \
  --allow=tcp:22 --source-ranges=35.235.240.0/20
gcloud compute routers create lab-router --network=default --region=$REGION
gcloud compute routers nats create lab-nat --router=lab-router --region=$REGION \
  --auto-allocate-nat-external-ips --nat-all-subnet-ip-ranges

# VMs with no external IP and a 300-minute auto-shutdown
gcloud compute instances create wazuh-server --zone=$ZONE --machine-type=e2-standard-4 \
  --no-address --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --boot-disk-size=60GB --boot-disk-type=pd-balanced --tags=wazuh \
  --metadata=startup-script='#!/bin/bash
shutdown -h +300'
gcloud compute instances create lab-victim --zone=$ZONE --machine-type=e2-small \
  --no-address --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud \
  --metadata=startup-script='#!/bin/bash
shutdown -h +300'

# Remove the default world-open SSH rule once IAP SSH works
gcloud compute firewall-rules delete default-allow-ssh --quiet
```

### Wazuh server (on wazuh-server)

```bash
sudo apt-get update -qq && sudo apt-get install -y curl
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
nohup sudo bash ./wazuh-install.sh -a > ~/wazuh-install.log 2>&1 < /dev/null &
# The install log and wazuh-install-files.tar hold the admin credentials and stay on the server.

# Freeze the Wazuh version
sudo sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
sudo apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```

### Wazuh agent (on lab-victim)

The repository lines follow the Wazuh Debian/Ubuntu agent installation guide.

```bash
sudo apt-get update && sudo apt-get install -y gnupg apt-transport-https curl
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | sudo tee -a /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo WAZUH_MANAGER="<SERVER_INTERNAL_IP>" WAZUH_AGENT_NAME=lab-victim apt-get install -y wazuh-agent=4.14.11-1
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
sudo sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
sudo apt-mark hold wazuh-agent
```

`<SERVER_INTERNAL_IP>` is the server's VPC address, read with
`gcloud compute instances describe wazuh-server --zone=$ZONE --format='value(networkInterfaces[0].networkIP)'`.

## First detection: failed SSH logins

On lab-victim, eight SSH attempts against localhost with a non-existent user:

```bash
for i in $(seq 1 8); do ssh -o BatchMode=yes -o StrictHostKeyChecking=no baduser@127.0.0.1 true || true; done
```

Alerts raised for agent `lab-victim` in `/var/ossec/logs/alerts/alerts.json`:

| Rule id | Level | Description | Count |
|---|---|---|---|
| 5710 | 5 | sshd: Attempt to login using a non-existent user | 7 |
| 5712 | 10 | sshd: brute force trying to get access to the system. Non existent user. | 1 |

Rule 5715 (level 3, "sshd: authentication success") also appears for every IAP SSH login made to administer the VM. It is not part of the test.

## Infrastructure checks

`checks/check_infra.sh all` verifies the account and quota, the VMs, the firewall, the NAT and no-external-IP design, the Wazuh services, the agent enrolment and version, the package holds, the sshd alert, and that `runs/` and `docs/` hold no addresses (other than the metadata server's, 169.254.169.254) or credentials.

## Suricata and the attacker VM

### HTTPS apt sources

The Ubuntu 24.04 images point `/etc/apt/sources.list.d/ubuntu.sources` at plain `http://` mirrors. On all three VMs the scheme was changed to `https://` and `sudo apt-get update` was run. The regional Google mirror and `security.ubuntu.com` both serve HTTPS, so the suites, components and mirror hosts are unchanged. Package indexes are signed either way; HTTPS also keeps the transfer private and stops a network path from serving stale or altered indexes.

```bash
sudo sed -i 's#http://#https://#g' /etc/apt/sources.list.d/ubuntu.sources
sudo apt-get update
```

The image's own `cloud-images-google-cloud-deb822.sources` entry already uses HTTPS.

### Attacker VM

`lab-attacker` (e2-micro, Ubuntu 24.04, no external IP, network tag `attacker`, 300-minute auto-shutdown) generates test traffic against `lab-victim` from inside the VPC. It reaches the internet only through `lab-nat` and is administered over IAP SSH. Its only added package is `nmap`.

```bash
gcloud compute instances create lab-attacker --zone=$ZONE --machine-type=e2-micro --no-address \
  --image-family=ubuntu-2404-lts-amd64 --image-project=ubuntu-os-cloud --tags=attacker \
  --metadata=startup-script='#!/bin/bash
shutdown -h +300'
```

### Suricata on lab-victim

Suricata 7.0.3 comes from the Ubuntu `universe` package (no PPA). Configuration changes:

- `/etc/suricata/suricata.yaml`: the `af-packet` interface is `ens4` (the VM's primary interface); `HOME_NET` keeps Suricata's default of the RFC 1918 private ranges, which covers the VPC; `EXTERNAL_NET` is `"any"`, as in the Wazuh Suricata guide, so traffic between lab VMs is matched by rules written for external sources.
- `/etc/default/suricata`: `IFACE=ens4`, `LISTENMODE=af-packet`.

```bash
sudo apt-get install -y suricata
sudo suricata-update                      # ET Open into /var/lib/suricata/rules/suricata.rules
sudo suricata -T -c /etc/suricata/suricata.yaml -v
sudo systemctl enable --now suricata
```

Ruleset as installed, before the changes below: 69,643 ET Open rules, 53,666 enabled, 274 enabled rules carrying `ET SCAN`. With the full ruleset loaded, MemAvailable on the 2 GB VM stayed between about 790 and 960 MB and no out-of-memory kill occurred, so the ruleset was not reduced. Loading the rules takes two to three minutes of CPU on the e2-small; an IAP SSH session held open during a restart or `suricata -T` can be dropped, so long Suricata commands are run detached.

### Wazuh agent input

One block inside `<ossec_config>` of `/var/ossec/etc/ossec.conf` on `lab-victim`, then `sudo systemctl restart wazuh-agent`:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/suricata/eve.json</location>
</localfile>
```

Source: https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html (its PPA install and `chmod 777` rule-file steps are not used here).

### First scan result

`sudo nmap -sS -p 1-1000 -T4 <victim internal address>` from `lab-attacker`, run twice (before and after the `EXTERNAL_NET` change), produced no Suricata alert and therefore no Wazuh alert. Suricata captured the scan (about 1,000 SYN packets and 1,000 closed flows per run in `eve.json` and `stats.log`), and the agent-to-server path works: the server holds alerts in the `suricata` group for `lab-victim` (rule 86601, level 3), from `ET USER_AGENTS Go HTTP Client User-Agent` and `ET INFO Go-http-client User-Agent Observed Outbound`. The cause is the ruleset: the ET Open `ET SCAN NMAP -sS window ...` signatures are commented out as published (10 of 21 nmap scan rules are enabled, none for `-sS`). They were enabled as described in the next section.

### nmap SYN scan signatures

The four `ET SCAN NMAP -sS window` signatures (window 1024, 2048, 3072 and 4096) are enabled with one entry in `/etc/suricata/enable.conf` on `lab-victim`, followed by `suricata-update` and a Suricata restart:

```bash
echo 're:ET SCAN NMAP -sS window' | sudo tee -a /etc/suricata/enable.conf
sudo suricata-update
sudo systemctl restart suricata
```

After the update all four signatures are active (not commented out) in `/var/lib/suricata/rules/suricata.rules`.

## Real-time file integrity monitoring

The agent's default syscheck scans every 43,200 s. Real-time monitoring is set on `lab-victim` by adding `realtime="yes"` to the existing directories entry in the `<syscheck>` block of `/var/ossec/etc/ossec.conf`, then `sudo systemctl restart wazuh-agent`:

```xml
<directories realtime="yes">/etc,/usr/bin,/usr/sbin</directories>
```

The entry lists three paths, so all three are monitored in real time.

## Custom rules deployment

`rules/local_rules.xml` replaces `/var/ossec/etc/rules/local_rules.xml` on `wazuh-server`. The file is sent base64-encoded over IAP SSH, owner and group are set to `wazuh:wazuh` and the mode to `660`, the configuration is tested with `wazuh-analysisd -t`, and the manager is restarted only if the test passes:

```bash
B64="$(base64 -w0 rules/local_rules.xml)"
gcloud compute ssh wazuh-server --zone=$ZONE --tunnel-through-iap --command="echo $B64 | base64 -d \
  | sudo tee /var/ossec/etc/rules/local_rules.xml >/dev/null \
  && sudo chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml \
  && sudo chmod 660 /var/ossec/etc/rules/local_rules.xml \
  && sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager"
```

`checks/check_rules.sh c4` confirms the server file's sha256 equals the repository file, the manager is active and `wazuh-analysisd -t` exits 0. The rules are described in [custom-rules.md](custom-rules.md).

## Suricata checks

`checks/check_suricata.sh all` verifies HTTPS-only apt sources on the three VMs (B1), the attacker VM's type, state, missing external IP and auto-shutdown (B2), Suricata's service, configuration test, rule count, `eve.json` and free memory (B3), the agent's `eve.json` input (B4), and Suricata alerts for `lab-victim` on the server (B5). Check A9 in `checks/check_infra.sh` counts only sshd alerts outside the `authentication_success` group.

## Teardown

Stop the three VMs at the end of each session:

```bash
gcloud compute instances stop wazuh-server lab-victim lab-attacker --zone=$ZONE
```

At final teardown, delete the three VMs, `lab-nat` and `lab-router`, and remove the project-wide SSH key that `gcloud compute ssh` added to project metadata.
