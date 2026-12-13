#!/bin/bash
# TP7 - Collecte des preuves dans ~/tp7, à lancer sur rt-ssir, dmz-nginx et web-wp.
# Ne copie jamais de clé privée : seulement configurations, règles, journaux et rapports.
set -u
mkdir -p ~/tp7
sudo cp /etc/nftables.conf ~/tp7/nftables.conf.tp7
sudo cp /etc/ssh/sshd_config.d/10-cle-uniquement.conf ~/tp7/
sudo /usr/sbin/sshd -T | grep -E "^(pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|permitrootlogin) " > ~/tp7/sshd-effectif.txt
sudo journalctl -k --no-pager | grep -E "DROP: " > ~/tp7/journal-drop.txt
sudo nft list ruleset > ~/tp7/apres-final-nft.ruleset
sudo cp ~/lynis-rt-ssir* ~/tp7/ 2>/dev/null     # routeur uniquement
sudo chown -R "$USER:$USER" ~/tp7
ls ~/tp7
