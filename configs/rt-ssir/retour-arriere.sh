#!/bin/bash
# TP7 - Retour arrière du routeur : revient au filtrage iptables du TP6
# Emplacement : /home/ssir/tp7/retour-arriere.sh - lancé par la minuterie tp7-retour ou à la main (sudo)
systemctl disable --now nftables
nft flush ruleset
systemctl enable nat-ssir
systemctl restart nat-ssir
echo "Retour arrière effectué le $(date)" >> /home/ssir/tp7/retour-arriere.log
