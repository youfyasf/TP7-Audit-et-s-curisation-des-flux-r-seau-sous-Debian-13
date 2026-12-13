#!/bin/bash
# TP7 - Active /etc/nftables.conf avec un retour arrière automatique dans 5 minutes.
# Usage (dans la VM, session SSH ouverte + console VirtualBox disponible) :
#   sudo ./activer_avec_filet.sh
# Puis, depuis un AUTRE terminal, tester SSH et le site. Si tout va bien :
#   sudo systemctl stop tp7-retour.timer
# Sinon, ne rien faire : ~/tp7/retour-arriere.sh s'exécute seul au bout de 5 minutes.
set -euo pipefail
CONF=/etc/nftables.conf
RETOUR=/home/ssir/tp7/retour-arriere.sh

[ "$(id -u)" -eq 0 ] || { echo "À lancer avec sudo"; exit 1; }
[ -x "$RETOUR" ] || { echo "Script de retour arrière absent : $RETOUR"; exit 1; }

# 1. Syntaxe vérifiée AVANT toute application
nft -c -f "$CONF" && echo "SYNTAXE nftables OK"

# 2. Filet de sécurité : retour arrière automatique dans 5 minutes
systemd-run --on-active=5min --unit=tp7-retour /bin/bash "$RETOUR"

# 3. Sur le routeur uniquement : l'ancien script iptables ne doit plus démarrer
if systemctl list-unit-files nat-ssir.service >/dev/null 2>&1; then
    systemctl disable nat-ssir || true
fi

# 4. Application et activation au démarrage
nft -f "$CONF"
systemctl enable nftables

echo "Règles appliquées. Testez depuis un autre terminal, puis :"
echo "  sudo systemctl stop tp7-retour.timer   (sinon retour arrière dans 5 min)"
