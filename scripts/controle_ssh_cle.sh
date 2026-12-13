#!/bin/bash
# TP7 - Contrôle obligatoire « SSH par clé uniquement » sur les trois machines.
# À lancer depuis WSL (poste d'administration 192.168.1.25).
# Conforme si : test positif = nom de la machine ; test négatif = "Permission denied (publickey)".
# Non conforme si le négatif affiche "(publickey,password)".
CLE=~/.ssh/id_rsa
BASTION=ssir@192.168.1.27
declare -A CIBLES=( [rt-ssir]="" [dmz-nginx]="192.168.51.10" [web-wp]="192.168.51.20" )

for nom in rt-ssir dmz-nginx web-wp; do
    ip=${CIBLES[$nom]}
    if [ -z "$ip" ]; then saut=(); dest=$BASTION; else saut=(-J "$BASTION"); dest=ssir@$ip; fi
    echo "== $nom"
    printf "  avec clé  : "
    ssh "${saut[@]}" -o BatchMode=yes -o IdentitiesOnly=yes -i "$CLE" "$dest" hostname 2>&1
    printf "  sans clé  : "
    ssh "${saut[@]}" -o PubkeyAuthentication=no \
        -o PreferredAuthentications=password,keyboard-interactive \
        -o BatchMode=yes "$dest" hostname 2>&1
done
