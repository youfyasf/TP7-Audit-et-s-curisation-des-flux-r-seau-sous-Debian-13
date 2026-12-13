#!/bin/bash
# TP7 - Retour arrière : revient au filtrage iptables du TP6
systemctl disable --now nftables
nft flush ruleset
systemctl enable nat-ssir
systemctl restart nat-ssir
echo "Retour arrière effectué le $(date)" >> /home/ssir/tp7/retour-arriere.log
