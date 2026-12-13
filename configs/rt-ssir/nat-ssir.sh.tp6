#!/bin/bash
# /usr/local/sbin/nat-ssir.sh (rt-ssir)
# Routage, NAT, publication DMZ et filtrage du routeur SSIR G1 (TP5 + TP6) - version finale
set -e
WAN=enp0s3          # rôle de eth1 (côté salle / Livebox)
LAN=br0             # pont LAN SSIR
DMZ=192.168.51.10   # reverse proxy Nginx

# Ajoute une règle seulement si elle n'existe pas déjà (pas de doublon)
ajoute() { local table=$1; shift; iptables -t "$table" -C "$@" 2>/dev/null || iptables -t "$table" -A "$@"; }

sysctl -w net.ipv4.ip_forward=1

# --- Politique par défaut : tout transit est interdit sauf autorisation explicite ---
iptables -P FORWARD DROP

# --- Flux autorisés ---
# 1. Le LAN SSIR peut sortir vers la salle / Internet (mises à jour, DNS amont...)
ajoute filter FORWARD -i $LAN -o $WAN -m conntrack --ctstate NEW,ESTABLISHED,RELATED -j ACCEPT
# 2. Retour des connexions établies vers le LAN
ajoute filter FORWARD -i $WAN -o $LAN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
# 3. La salle peut joindre UNIQUEMENT le reverse proxy, en HTTP
ajoute filter FORWARD -i $WAN -o $LAN -p tcp -d $DMZ --dport 80 -m conntrack --ctstate NEW -j ACCEPT

# --- Journalisation des refus (limitée pour ne pas saturer les journaux) ---
ajoute filter FORWARD -m limit --limit 5/min -j LOG --log-prefix "FWD-DROP: " --log-level 4

# --- NAT ---
# Sortie du LAN masquée derrière l'adresse de enp0s3
ajoute nat POSTROUTING -o $WAN -j MASQUERADE
# Publication : seul le trafic HTTP adressé AU ROUTEUR (dst-type LOCAL) est redirigé vers la DMZ
ajoute nat PREROUTING -i $WAN -p tcp --dport 80 -m addrtype --dst-type LOCAL -j DNAT --to-destination $DMZ:80
