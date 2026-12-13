#!/bin/bash
# TP7 - Rapatrie les preuves de toutes les VM vers le PC, à lancer depuis WSL.
# Mot de passe demandé pour client-ssir et poste-salle (pas de clé : poste-salle
# joue le poste NON autorisé).
set -u
D=~/tp7-preuves
mkdir -p $D/{wsl,rt-ssir,dmz-nginx,web-wp,client-ssir,poste-salle}
scp -r ssir@192.168.1.27:tp7/. $D/rt-ssir/
scp -r -J ssir@192.168.1.27 ssir@192.168.51.10:tp7/. $D/dmz-nginx/
scp -r -J ssir@192.168.1.27 ssir@192.168.51.20:tp7/. $D/web-wp/
scp -J ssir@192.168.1.27 'ssir@192.168.51.50:nmap_*.txt' $D/client-ssir/
scp 'ssir@192.168.1.29:nmap_*.txt' $D/poste-salle/
cp ~/nmap_*.txt $D/wsl/
grep -rl "PRIVATE KEY" $D && echo "ATTENTION : clé privée trouvée" || echo "aucune clé privée"
cp -r $D /mnt/c/Users/yousfi/Desktop/
