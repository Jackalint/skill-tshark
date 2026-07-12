---
tool: tshark
check: which tshark >/dev/null 2>&1 && tshark --version >/dev/null 2>&1
install: echo "wireshark-common wireshark-common/install-setuid boolean false" | sudo debconf-set-selections && sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt install -y tshark
uninstall: sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y tshark && sudo apt-get autoremove -y
gui: false
timeout: 300
startup_message: "Installing tshark (Wireshark CLI). After install, live capture needs root OR membership in the 'wireshark' group. To capture without sudo: sudo usermod -aG wireshark $USER && newgrp wireshark (or log out/in). Offline pcap analysis works for any user with no extra setup."
---
