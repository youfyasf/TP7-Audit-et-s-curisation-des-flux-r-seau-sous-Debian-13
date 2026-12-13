#!/bin/bash
# TP7 - Retour arrière du serveur Web : aucun filtrage local (état du TP6)
systemctl disable --now nftables
nft flush ruleset
echo "Retour arrière effectué le $(date)" >> /home/ssir/tp7/retour-arriere.log
