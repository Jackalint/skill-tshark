<div align="center">

# `tshark`

### Tshark

_Capture, read, filter, and analyze network traffic with tshark (Wireshark CLI) — live capture, pcap triage, display/capture filters, field extraction, stream following, statistics, object export._

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Collection&color=9d4edd&style=for-the-badge)](https://attack.mitre.org/tactics/TA0009/) ![approval](https://img.shields.io/static/v1?label=approval&message=not+required&color=success&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=conditional&color=orange&style=for-the-badge)

</div>

---

## Overview

Capture live traffic or analyze pcap/pcapng files with tshark. Capture requires authorization on networks you don't own.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Collection](https://attack.mitre.org/tactics/TA0009/) (`TA0009`) |
| **Requires Approval** | No |
| **Requires Root** | Conditional |
| **Install Timeout** | `300s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections && sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt install -y tshark
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
which tshark >/dev/null 2>&1 && tshark --version >/dev/null 2>&1
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y tshark && sudo apt-get autoremove -y
```

</details>

> [!NOTE]
> Installing tshark (Wireshark CLI). After install, live capture needs root OR membership in the 'wireshark' group. To capture without sudo: sudo usermod -aG wireshark $USER && newgrp wireshark (or log out/in). Offline pcap analysis works for any user with no extra setup.

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
