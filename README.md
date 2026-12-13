# TP7 - Audit et sécurisation des flux réseau sous Debian 13

**Auteur :** Youcef Yousfi - STRI 5A, UPSSITECH
**Enseignant :** Fabrice Crasnier
**UE :** Sécurité des systèmes et des composants

## Sommaire

1. [Objectif](#1-objectif)
2. [Adaptation de l'environnement](#2-adaptation-de-lenvironnement)
3. [Architecture, flux et points de contrôle](#3-architecture-flux-et-points-de-contrôle)
4. [Démarche et sécurité de l'intervention](#4-démarche-et-sécurité-de-lintervention)
5. [Contrôle préalable : SSH par clé uniquement](#5-contrôle-préalable--ssh-par-clé-uniquement)
6. [Audit initial](#6-audit-initial)
7. [Matrice de flux](#7-matrice-de-flux)
8. [Configuration nftables](#8-configuration-nftables)
9. [Procès-verbal de tests](#9-procès-verbal-de-tests)
10. [Retour arrière et persistance](#10-retour-arrière-et-persistance)
11. [Problèmes rencontrés](#11-problèmes-rencontrés)
12. [Réponses aux questions de l'énoncé](#12-réponses-aux-questions-de-lénoncé)
13. [Limites et pistes d'amélioration](#13-limites-et-pistes-damélioration)
14. [Contenu du dépôt](#14-contenu-du-dépôt)

---

## 1. Objectif

Faire passer l'infrastructure du TP6 (routeur, reverse proxy Nginx, serveur Web) d'un état **fonctionnel** à un état où les **connexions entrantes sont maîtrisées et prouvées**. La démarche est la même sur les trois machines :

**observer → auditer → identifier les flux légitimes → définir la politique → filtrer → tester → documenter.**

| Séquence | Machine | Travail réalisé |
|---|---|---|
| Préalable | Les 3 machines | SSH par clé uniquement, vérifié par la configuration effective et par des tests positif et négatif |
| 1 | Routeur `rt-ssir` | Relevé, Lynis, Nmap, matrice de flux, migration iptables vers **nftables natif** (INPUT et FORWARD, IPv4 et IPv6) |
| 2 | Proxy `dmz-nginx` | HTTP accepté seulement depuis les sources prévues, SSH réservé au bastion |
| 3 | Serveur Web `web-wp` | HTTP uniquement depuis le proxy, plus aucun accès direct |
| Fin | Les 3 machines | Tests avant/après, persistance, test de retour arrière |

L'énoncé, intitulé « TP4 », s'appuie sur un « TP3 » : ce dernier correspond à notre **TP6** (DMZ avec reverse proxy).

### Note pédagogique : intérêt et limites de la virtualisation

Comme pour les TP5 et TP6, le TP a été réalisé sur des machines virtuelles VirtualBox. Pour ce TP, l'écart avec l'énoncé est minime. Celui-ci impose Debian 13, le système de toutes les VM, et ne porte que sur des couches logicielles : audit, filtrage et authentification SSH, sans Wi-Fi ni contrainte propre au Raspberry Pi. Les objectifs sont donc intégralement couverts.

La virtualisation renforce même plusieurs exigences de l'énoncé :

- la **console VirtualBox** de chaque VM fournit l'accès de secours exigé avant toute modification du filtrage ;
- les **instantanés** rendent le retour arrière fiable ;
- un **second poste de la salle, non autorisé**, ne coûte qu'un clone (`poste-salle`). On peut ainsi comparer trois points d'observation : le poste d'administration, le poste non autorisé et le LAN SSIR.

Elle a aussi des limites :

- le réseau de la « salle » est un **réseau domestique** : les scans Nmap ont été strictement limités aux machines du TP ;
- le poste d'administration et les VM partagent la **même machine physique**. Le pont VirtualBox dépend de la carte de l'hôte, ce qui a provoqué un incident après une mise en veille du PC (section 11) ;
- comme le souligne l'énoncé, la « DMZ » partage le réseau des serveurs internes. Les flux entre ces machines ne traversent pas le routeur, d'où le **filtrage local** sur le proxy et le serveur Web.

## 2. Adaptation de l'environnement

| Élément de l'énoncé | Composant utilisé | Adresse |
|---|---|---|
| Salle de cours 192.168.100.0/24 | Réseau de la Livebox | 192.168.1.0/24 |
| Routeur, `eth1` 192.168.100.20 | VM `rt-ssir`, `enp0s3` | 192.168.1.27 |
| Routeur, `br0` | VM `rt-ssir`, `br0` (port `enp0s8`) | 192.168.51.1 |
| Reverse proxy Nginx | VM `dmz-nginx` | 192.168.51.10 |
| Serveur Web interne | VM `web-wp` (Apache, WordPress, MariaDB) | 192.168.51.20 |
| NAS Nextcloud (hors progression) | VM `nas-nc` | 192.168.51.30 |
| Poste d'administration désigné | PC Windows 11, WSL Ubuntu, Nmap 7.94 | 192.168.1.25 |
| Autre poste de la salle (non autorisé) | **VM `poste-salle`** (clone de `debian-base`, 512 Mo, accès par pont, Nmap 7.95), **sans clé SSH** vers le routeur | 192.168.1.29 |
| Poste du LAN SSIR | VM `client-ssir` (Nmap 7.95) | 192.168.51.50 |
| Console locale / accès de secours | Fenêtre VirtualBox de chaque VM | - |

Outils installés : Lynis 3.1.4 et nftables 1.1.3 sur les trois machines. Le paquet nftables est installé dès le départ, mais n'est activé qu'après validation de la matrice de flux.

## 3. Architecture, flux et points de contrôle

### Flux autorisés et interdits

Les points de contrôle sont les chaînes **INPUT** et **FORWARD** du routeur et la chaîne **INPUT** du proxy et du serveur Web.

```mermaid
flowchart LR
    subgraph SALLE["Salle - 192.168.1.0/24"]
        ADM["Poste admin<br/>192.168.1.25"]
        PS["poste-salle<br/>non autorisé<br/>192.168.1.29"]
    end

    subgraph RT["rt-ssir - nftables"]
        IN["INPUT - policy drop<br/>R1 SSH admin<br/>R7 DNS/DHCP LAN<br/>log IN-DROP"]
        NAT["PREROUTING<br/>DNAT tcp/80 vers 51.10"]
        FWD["FORWARD - policy drop<br/>R4 ct status dnat<br/>R9 sortie LAN<br/>log FWD-DROP"]
    end

    subgraph LAN["LAN SSIR - 192.168.51.0/24"]
        PX["dmz-nginx 51.10<br/>INPUT drop<br/>80 : salle + routeur<br/>22 : routeur<br/>log PROXY-DROP"]
        WEB["web-wp 51.20<br/>INPUT drop<br/>80 : proxy seul<br/>22 : routeur<br/>log WEB-DROP"]
        CLI["client-ssir 51.50"]
    end

    ADM ==>|"SSH 22 - R1"| IN
    ADM ==>|"HTTP 80 - R4"| NAT
    PS ==>|"HTTP 80 - R4"| NAT
    NAT ==> FWD ==>|"80 après DNAT"| PX
    PX ==>|"HTTP 80 - W1"| WEB
    CLI ==>|"DNS, DHCP - R7"| IN
    CLI ==>|"Internet - R9"| FWD

    PS -.-x|"SSH IPv4/IPv6 - R2, R3"| IN
    PS -.-x|"accès direct au LAN - R5, R6"| FWD
    CLI -.-x|"SSH routeur - R8"| IN
    CLI -.-x|"22 et 80 directs - P4, W2"| WEB
```

Légende : flèches pleines = flux autorisés ; pointillés terminés par une croix = flux refusés et journalisés.

### Points de contrôle par machine

| Machine | Chaîne | Politique | Autorisé | Journal des refus |
|---|---|---|---|---|
| `rt-ssir` | INPUT | DROP | SSH depuis .25 ; DNS/DHCP depuis `br0` ; ping admin et LAN ; ICMP/ICMPv6 nécessaires | `IN-DROP:` |
| `rt-ssir` | FORWARD | DROP | Sortie du LAN ; HTTP vers le proxy **seulement après DNAT** ; retours | `FWD-DROP:` |
| `rt-ssir` | OUTPUT | ACCEPT | Rebond SSH, mises à jour, DNS amont | - |
| `dmz-nginx` | INPUT | DROP | 80 depuis la salle et le routeur ; 22 depuis le routeur ; ping LAN | `PROXY-DROP:` |
| `web-wp` | INPUT | DROP | 80 depuis le proxy seul ; 22 depuis le routeur ; ping LAN | `WEB-DROP:` |

## 4. Démarche et sécurité de l'intervention

L'énoncé interdit de passer en DROP par SSH sans accès de secours. Chaque activation a donc suivi la même procédure, automatisée par [`activer_avec_filet.sh`](scripts/activer_avec_filet.sh) :

```mermaid
flowchart LR
    A["Instantané<br/>« TP7 avant »"] --> B["Sauvegarde<br/>règles + config"]
    B --> C["retour-arriere.sh<br/>prêt avant activation"]
    C --> D["nft -c<br/>syntaxe OK ?"]
    D -->|oui| E["Minuterie 5 min<br/>systemd-run"]
    E --> F["nft -f + enable"]
    F --> G{"Tests depuis<br/>un 2e terminal"}
    G -->|OK| H["stop tp7-retour.timer"]
    G -->|KO| I["Retour arrière<br/>automatique"]
```

Trois filets de sécurité étaient en place à chaque activation :

1. l'instantané VirtualBox ;
2. la console VirtualBox, indépendante du réseau ;
3. le retour arrière automatique au bout de 5 minutes :
   ```bash
   sudo systemd-run --on-active=5min --unit=tp7-retour /bin/bash /home/ssir/tp7/retour-arriere.sh
   ```

Le troisième filet s'est réellement déclenché sur `web-wp` (section 10).

## 5. Contrôle préalable : SSH par clé uniquement

**Constat initial (J01, J02) : non conforme sur les trois machines.**

| Paramètre effectif (`sshd -T -C`) | Avant | Après | Attendu |
|---|---|---|---|
| `pubkeyauthentication` | yes | yes | yes |
| `passwordauthentication` | **yes** ❌ | no | no |
| `kbdinteractiveauthentication` | no | no | no |
| `permitrootlogin` | without-password | no | no (conseillé) |

La correction ne modifie pas le fichier d'origine. Elle passe par un fichier dédié, [`/etc/ssh/sshd_config.d/10-cle-uniquement.conf`](configs/commun/10-cle-uniquement.conf), pris en compte grâce à la directive `Include` de `sshd_config`. Elle est suivie de `sshd -t` et d'un `systemctl reload ssh`.

**Tests depuis le poste d'administration (J02, J04) :**

| Machine | Test positif (clé, `BatchMode`) | Test négatif (sans clé), avant | Test négatif, après |
|---|---|---|---|
| `rt-ssir` | `rt-ssir` ✅ | `Permission denied (publickey,password)` ❌ | `Permission denied (publickey)` ✅ |
| `dmz-nginx` | `dmz-nginx` ✅ | `(publickey,password)` ❌ | `(publickey)` ✅ (après reprise) |
| `web-wp` | `web-wp` ✅ | `(publickey,password)` ❌ | `(publickey)` ✅ |

Le message `Permission denied` prouve que le **service SSH a bien été atteint** : le refus vient de l'authentification, pas du réseau. La liste entre parenthèses donne les méthodes encore proposées par le serveur. Le test se rejoue avec [`controle_ssh_cle.sh`](scripts/controle_ssh_cle.sh).

> La clé contrôle **l'identité** ; le filtrage contrôle **quelles sources** peuvent atteindre TCP 22. Les deux sont complémentaires.

## 6. Audit initial

### 6.1 Inventaire du routeur (livrable 1, J05)

| Élément | Constat |
|---|---|
| Interfaces | `enp0s3` (salle) 192.168.1.27/24 + **IPv6 globale** ; `br0` (LAN) 192.168.51.1/24, port `enp0s8` |
| Routage | `ip_forward = 1` ; `ipv6 forwarding = 0` ; route par défaut vers 192.168.1.1 |
| En écoute (`ss`) | `sshd` 22 sur **0.0.0.0 et [::]** ; `dnsmasq` 53 sur 192.168.51.1, 127.0.0.1, ::1, fe80%br0 ; 67/udp sur `br0` |
| Filtrage | iptables **v1.8.11 (nf_tables)** : INPUT **ACCEPT et vide** ; FORWARD DROP avec 4 règles ; `ip6tables-save` **vide** |
| NAT | DNAT TCP/80 `fib daddr type local` vers 192.168.51.10:80 ; MASQUERADE sur `enp0s3` |
| Services | `nat-ssir` enabled (script iptables du TP6) ; `nftables` disabled |

**Risques identifiés :**

| # | Constat | Risque |
|---|---|---|
| A1 | INPUT en ACCEPT, sans règle | Tout service du routeur est joignable depuis la salle |
| A2 | SSH écoute sur toutes les interfaces | Tout poste de la salle peut tenter une connexion |
| A3 | Aucune règle IPv6, alors que SSH écoute sur `[::]` et que le routeur a une IPv6 globale | **Contournement complet** du filtrage IPv4 |
| A4 | Filtrage en iptables-nft appliqué par un script maison | Deux outils pour une politique ; risque de règles concurrentes |
| A5 | 192.168.51.10:80 joignable **sans passer par le DNAT** (règle FORWARD 3 du TP6) | Proxy exposé à toute personne ajoutant une route |

Sur le proxy et le serveur Web, **aucune règle** n'existait (J13, J17). Le LAN joignait donc 22 et 80 sur les deux machines, et le routeur joignait directement `web-wp:80`.

### 6.2 Synthèse Lynis du routeur (livrable 2, J06)

Indice de durcissement : **63** ([rapport complet](preuves/fichiers-bruts/rt-ssir/lynis-rt-ssir-report.dat)). Lynis détecte iptables et nftables, et considère le jeu de règles comme vide (`firewall_empty_ruleset=1`).

| Constat (code) | Risque | Pertinence pour le routeur | Décision |
|---|---|---|---|
| **FIRE-4512** « iptables modules loaded, but no rules active » | Routeur sans protection | **Élevée, à nuancer** : Lynis interroge iptables à l'ancienne et ne voit pas tout nf_tables. Le constat reste juste pour INPUT (vide) et IPv6 (rien) | Confirmé par `nft list ruleset`, **corrigé** par nftables |
| **NETW-3015** `enp0s8` en mode promiscuité | Écoute de trafic non destiné | Faible : c'est un port du pont `br0`, qui doit recevoir toutes les trames | **Exception justifiée** |
| **NETW-2705** un seul DNS dans `resolv.conf` | Perte de résolution pour le routeur | Faible : dnsmasq a ses propres serveurs amont | Noté, hors périmètre des flux |
| **NETW-3200** dccp, sctp, rds, tipc disponibles | Surface d'attaque du noyau | Faible, aucun usage | Durcissement système, exclu par l'énoncé |
| **SSH-7408** `AllowTcpForwarding` | Tunnel vers le LAN via SSH | **À ne pas appliquer** : cette fonction permet le rebond `ssh -J` vers le proxy et le serveur | Conservé (bastion) ; applicable sur `dmz-nginx` et `web-wp` |
| SSH-7408 `MaxAuthTries`, `LogLevel VERBOSE`, `X11Forwarding` | Force brute, traçabilité | Moyenne | Pistes d'amélioration |
| SSH-7408 `Port 22` | Scans automatiques | Faible (sécurité par l'obscurité) | Non appliqué : on filtre les sources |
| BOOT-*, AUTH-* | Sécurité locale | Hors périmètre | Non traités |

**Enseignement :** Lynis ne signale ni le SSH ouvert sur toutes les interfaces ni l'absence de filtrage IPv6. Ce n'est **pas un scanner de ports** : il doit être complété par `ss` et Nmap.

### 6.3 Comparatif Nmap / ss (livrable 3, J05, J07 à J09)

| Port du routeur | `ss` (local) | Nmap depuis l'admin | Nmap depuis `poste-salle` | Nmap depuis le LAN | Explication de l'écart |
|---|---|---|---|---|---|
| 22/tcp | 0.0.0.0 et [::] | ouvert | **ouvert** ❌ | ouvert | Aucun filtrage INPUT |
| 22/tcp en IPv6 | [::] | non testé (WSL sans IPv6) | **ouvert** ❌ | - | Aucune règle IPv6 |
| 80/tcp | **aucun processus** | ouvert, *nginx* | ouvert, *nginx* | fermé | **DNAT** : c'est le proxy qui répond. Il ne concerne que `enp0s3`, d'où « fermé » vu du LAN |
| 53 tcp/udp | 192.168.51.1, localhost | fermé | fermé | ouvert (dnsmasq 2.91) | dnsmasq n'écoute que côté LAN ✅ |
| 67/udp | `br0` | - | - | ouvert | Limité au LAN ✅ |

Destinations internes depuis `poste-salle`, **avec une route ajoutée** vers 192.168.51.0/24 (J08) :

| Cible | 22 | 80 | 443 | 3306 |
|---|---|---|---|---|
| 192.168.51.10 (proxy) | filtré | **ouvert** ⚠️ (A5) | filtré | filtré |
| 192.168.51.20 (Web) | filtré | filtré | filtré | filtré |
| 192.168.51.30 (NAS) | filtré | filtré | filtré | filtré |

Les deux états se lisent ainsi :

- **filtered** : aucune réponse, le paquet est rejeté par une politique DROP ;
- **closed** : la machine répond par un RST, car aucun programme n'écoute sur ce port.

## 7. Matrice de flux (livrable 4)

### Routeur `rt-ssir`

| # | Source | Destination | Service | Décision | Chaîne | Justification |
|---|---|---|---|---|---|---|
| R1 | Admin 192.168.1.25 | Routeur côté salle | TCP 22 | ✅ | INPUT | Seule source d'administration désignée |
| R2 | Autres postes de la salle | Routeur | TCP 22 | ❌ | INPUT | Risque A2 |
| R3 | Tous | Routeur en IPv6 | TCP 22 et autres | ❌ | INPUT | Risque A3 ; administration en IPv4 |
| R4 | Salle | 192.168.1.27 → proxy 51.10 | TCP 80 par DNAT | ✅ | NAT + FORWARD | Service publié |
| R5 | Salle | 51.10 **en direct** | TCP 80 | ❌ | FORWARD | Risque A5 : `ct status dnat` exigé |
| R6 | Salle | 51.20 et 51.30 en direct | Tout | ❌ | FORWARD | Déjà refusé au TP6, conservé |
| R7 | Clients du LAN (`br0`) | Routeur 51.1 | DNS 53 tcp/udp, DHCP 67 | ✅ | INPUT | Besoin réel (Nmap et `ss`) |
| R8 | Clients du LAN | Routeur | TCP 22 | ❌ | INPUT | Pas d'administration depuis le LAN |
| R9 | LAN | Salle, Internet | Trafic initié depuis l'intérieur | ✅ (NAT) | FORWARD | Mises à jour, comme au TP6 |
| R10 | Pairs concernés | - | established, related | ✅ | INPUT, FORWARD | Réponses aux connexions légitimes |
| R11 | Admin, LAN, voisins | Routeur | ping ; ICMPv6 voisinage et RA ; erreurs ICMP | ✅ | INPUT | Diagnostic, fonctionnement d'IPv6 |
| R12 | Routeur | Proxy, serveur Web, Internet | SSH (rebond), mises à jour, DNS amont | ✅ | OUTPUT (ACCEPT) | Bastion d'administration |
| R13 | Tout autre flux | Routeur ou LAN | - | ❌ journalisé | INPUT, FORWARD | Politique par défaut DROP |

### Reverse proxy `dmz-nginx` et serveur Web `web-wp`

| # | Source | Service | Décision | Justification |
|---|---|---|---|---|
| P1 | Salle 192.168.1.0/24 | TCP 80 | ✅ | Le DNAT conserve l'adresse du client : c'est elle que voit le proxy |
| P2 | Routeur 51.1 | TCP 80 | ✅ | Tests et supervision |
| P3 | Routeur 51.1 (bastion) | TCP 22 | ✅ | Administration par `ssh -J` |
| P4 | Autres machines du LAN | TCP 22 et 80 | ❌ | Non prévu |
| P5 | LAN | ICMP echo | ✅ | Diagnostic |
| P6 | Tout le reste | - | ❌ journalisé | Politique DROP |
| W1 | Proxy 51.10 uniquement | TCP 80 | ✅ | « Préserver les connexions provenant du reverse proxy » |
| W2 | Routeur, `client-ssir`, salle | TCP 80 en direct | ❌ | « Empêcher l'accès HTTP direct », y compris dans le LAN |
| W3 | Routeur 51.1 (bastion) | TCP 22 | ✅ | Administration |
| W4 | LAN | ICMP echo | ✅ | Diagnostic |
| W5 | Tout le reste, dont MariaDB 3306 | - | ❌ journalisé | Politique DROP |

**Alternatives écartées :**

- SSH ouvert à toute la salle, avec la clé comme seule protection : c'est plus simple, mais contraire à l'énoncé ;
- administration uniquement par VPN (WireGuard) ou depuis le LAN : c'est plus strict, mais hors périmètre.

## 8. Configuration nftables (livrable 5)

Les fichiers complets et commentés, vérifiés par `nft -c`, sont les suivants :

- [`configs/rt-ssir/nftables.conf`](configs/rt-ssir/nftables.conf) ;
- [`configs/dmz-nginx/nftables.conf`](configs/dmz-nginx/nftables.conf) ;
- [`configs/web-wp/nftables.conf`](configs/web-wp/nftables.conf).

Ils sont chargés au démarrage par `nftables.service` (enabled).

**Choix structurants :**

| Choix | Justification |
|---|---|
| `flush ruleset` en tête de fichier | Supprime les tables héritées d'iptables-nft : **un seul jeu de règles**, sans doublon ni contradiction (A4) |
| `table inet filtre` | Une seule table pour **IPv4 et IPv6** : l'IPv6 est filtré par la même politique (A3) |
| Distinction explicite INPUT / FORWARD / OUTPUT | INPUT protège le routeur, FORWARD les flux qui le traversent ; OUTPUT reste ouvert pour le rebond SSH et les mises à jour |
| `ct status dnat` dans FORWARD (R4) | Le proxy n'est joignable depuis la salle **que par l'adresse publiée**, plus par une route directe (A5) |
| `fib daddr type local` sur le DNAT | Équivalent nftables de `addrtype LOCAL` du TP6 : seul le trafic adressé au routeur est redirigé |
| Règles filtrées par interface **et** par source (`iifname $WAN ip saddr $ADMIN`) | Une adresse usurpée sur la mauvaise interface ne passe pas |
| `meta pkttype { broadcast, multicast } drop` placé **après** R7 | Supprime le bruit des diffusions de la salle (objets connectés, NetBIOS) sans bloquer le DHCP du LAN |
| `limit rate 5/minute ... log prefix` | Traçabilité des refus sans saturer les journaux |
| Filtrage **local** sur le proxy et le serveur | Les flux du LAN ne traversent pas le routeur : seul l'hôte lui-même peut les contrôler |

**Extrait du routeur, avec les fonctions du TP6 préservées :**

```nft
chain input {
    type filter hook input priority filter; policy drop;
    ct state established,related accept comment "R10 retours des connexions légitimes"
    iifname $WAN ip saddr $ADMIN tcp dport 22 ct state new accept comment "R1 SSH admin"
    iifname $LAN udp dport { 53, 67 } accept comment "R7 DNS/DHCP"
    iifname $LAN tcp dport 53 accept comment "R7 DNS tcp"
    meta pkttype { broadcast, multicast } drop comment "bruit salle, non journalisé"
    limit rate 5/minute counter log prefix "IN-DROP: "
}
chain forward {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept comment "R10 retours"
    iifname $LAN oifname $WAN ip saddr $LAN_NET accept comment "R9 sortie LAN"
    iifname $WAN oifname $LAN ip daddr $PROXY tcp dport 80 ct status dnat accept comment "R4 HTTP publié"
    limit rate 5/minute counter log prefix "FWD-DROP: "
}
# table ip nat : DNAT tcp/80 vers 192.168.51.10 (R4) et MASQUERADE (R9), repris du TP6
```

Ces règles préservent toutes les fonctions du TP6, comme le montre J11 :

- le **DNAT** vers Nginx (site publié accessible) ;
- le **NAT de sortie** (`client-ssir` joint `deb.debian.org`) ;
- **dnsmasq** (UDP 53 et 67 ouverts depuis le LAN) ;
- les **réponses** aux connexions établies.

## 9. Procès-verbal de tests (livrable 6)

### Tests exigés par l'énoncé (section 4.9)

| Test | Origine → cible | Commande | Avant | Après | Preuve |
|---|---|---|---|---|---|
| Accès à `http://192.168.1.27` | PC salle → routeur | `curl -s http://192.168.1.27/ping` et titre | OK | **OK** (`OK - Reverse proxy SSIR G1`, `WordPress SSIR G1`) | J10, J14, J18 |
| SSH au routeur | Admin 192.168.1.25 | `ssh ssir@192.168.1.27 hostname` | OK | **OK** | J10 |
| SSH au routeur | `poste-salle` 192.168.1.29 | `ssh -o ConnectTimeout=5` | possible | **Connection timed out** ✅ | J11 |
| SSH au routeur en IPv6 | `poste-salle` | `nmap -6 -sT -Pn` | 22 ouvert | **1000 ports filtrés** ✅ | J08, J11 |
| HTTP direct vers 51.20 | `poste-salle` + route | `nmap -sT -Pn` | filtré | **filtré** ✅ | J08, J11 |
| Accès au NAS 51.30 | `poste-salle` + route | `nmap -sT -Pn` | filtré | **filtré** ✅ | J08, J11 |
| DNS et DHCP du LAN | `client-ssir` → 51.1 | `sudo nmap -sU -p 53,67` | ouverts | **ouverts** ✅ | J09, J11 |
| Flux sortants du LAN | `client-ssir` → Internet | `ping -c 2 deb.debian.org` | OK | **OK** ✅ | J11 |
| SSH par clé / sans clé | Admin → 3 machines | `controle_ssh_cle.sh` | `(publickey,password)` | **`(publickey)`** ✅ | J02, J04 |

### Tests complémentaires

| Test | Origine → cible | Avant | Après | Règle | Preuve |
|---|---|---|---|---|---|
| Scan du routeur | Admin | 22, 80 ouverts ; 998 *closed* | 22, 80 ouverts ; 998 **filtered** | R1, R4, R13 | J07, J11 |
| Scan du routeur | `poste-salle` | 22, 80 ouverts | **80 seul** ouvert | R2, R4 | J08, J11 |
| Proxy en direct (route ajoutée) | `poste-salle` → 51.10:80 | **ouvert** | **filtré** | R5 (`ct status dnat`) | J08, J11 |
| SSH du routeur depuis le LAN | `client-ssir` → 51.1:22 | ouvert | **filtré** (53 ouvert) | R7, R8 | J09, J11 |
| Proxy depuis le LAN | `client-ssir` → 51.10 (22, 80, 443) | 22, 80 ouverts ; 443 *closed* | **tout filtré** | P4, P6 | J13, J15 |
| Rebond SSH vers le proxy | Admin → routeur → 51.10 | OK | **OK** | P3 | J14 |
| Serveur Web depuis le LAN | `client-ssir` → 51.20 (22, 80, 443, 3306) | 22, 80 ouverts | **tout filtré** | W2, W5 | J17, J19 |
| HTTP direct depuis le routeur | `rt-ssir` → 51.20:80 | **80 OUVERT** | **80 BLOQUÉ** | W1, W2 | J17, J19 |
| WordPress via le proxy | Admin → `wp-login.php` | 200 | **200** | W1 | J18 |
| Rebond SSH vers le serveur Web | Admin → routeur → 51.20 | OK | **OK** | W3 | J18 |
| Journalisation | Routeur, proxy, serveur | - | `IN-DROP` (86 paquets), `FWD-DROP` (5), `PROXY-DROP` (.50), `WEB-DROP` (.50 → 3306, .1 → 80) | R13, P6, W5 | J12, J15, J19 |

**Comment lire ces tests :**

- Les refus sont prouvés par **trois éléments concordants** : l'état *filtered* dans Nmap (et non *closed*), une ligne de journal portant la source et le port, et la hausse des compteurs.
- Le test vers le LAN a été fait **avec une route explicite**. Comme l'exige l'énoncé, un échec dû au seul routage ne prouve rien.

## 10. Retour arrière et persistance (livrable 7)

### Méthode

Chaque machine dispose d'un script `~/tp7/retour-arriere.sh`, écrit **avant** l'activation :

- **routeur** ([`retour-arriere.sh`](configs/rt-ssir/retour-arriere.sh)) : désactive nftables, vide les règles, puis réactive et relance `nat-ssir`. On retrouve exactement l'état du TP6 ;
- **proxy et serveur Web** : désactivent nftables et vident les règles, ce qui ramène à l'état du TP6, où il n'y avait aucun filtrage local.

Le script s'exécute **automatiquement au bout de 5 minutes**, sauf si l'opérateur annule la minuterie après avoir vérifié que tout fonctionne. Les instantanés « TP7 avant » restent le dernier recours.

### Résultat du test de restauration (`web-wp`, J20)

La minuterie n'a pas été annulée après les tests de l'étape 8. Le retour arrière s'est donc **déclenché seul à 14:31:36**. On l'a exploité comme test complet :

| Phase | Pare-feu | `client-ssir` → 51.20 | Site via le proxy |
|---|---|---|---|
| Politique appliquée | active, enabled | tout filtré | OK |
| Retour arrière (14:31:36) | **inactive, disabled, 0 règle** | 22 et 80 **ouverts** (état du TP6) | OK |
| Réapplication (`nft -c`, `nft -f`, `enable --now`) | active, enabled | **tout filtré** | OK ; SSH par rebond OK |

Le journal `retour-arriere.log` horodate l'exécution. La restauration est donc **éprouvée** : elle ramène l'état antérieur sans perte de service, et la politique se réapplique proprement.

### Persistance après redémarrage (J21)

| Machine | Vérification après redémarrage | Résultat |
|---|---|---|
| `rt-ssir` | `systemctl is-enabled nftables nat-ssir` ; règles commentées | `enabled` / `disabled` ; 10 règles commentées rechargées |
| `dmz-nginx`, `web-wp` | `systemctl is-active nftables` ; site publié | `active`, `active` ; `WordPress SSIR G1` |

Instantanés « TP7 OK » pris sur les six VM (C30a à C30f).

## 11. Problèmes rencontrés

| # | Problème | Cause | Solution |
|---|---|---|---|
| 1 | `dmz-nginx` toujours `(publickey,password)` après la correction SSH | Le début du bloc `tee <<'EOF'` a été perdu au collage : le fichier n'a pas été créé (J03), mais `sshd -t` affichait quand même « OK » | Fichier recréé, `reload ssh`, contrôle par `sshd -T`. **La configuration effective fait foi**, pas la présence d'un fichier |
| 2 | `sysctl`, `lynis`, `nft` : « commande introuvable » | Sous Debian 13, ces outils sont dans `/usr/sbin`, hors du PATH d'un utilisateur | Lancement avec `sudo` |
| 3 | « REMOTE HOST IDENTIFICATION HAS CHANGED » vers 192.168.1.29 | Clés d'hôte régénérées sur le clone `poste-salle` | `ssh-keygen -R 192.168.1.29` |
| 4 | Nmap depuis le LAN : « Host seems down » après durcissement | Sans les droits root, Nmap teste la présence de l'hôte sur 80/443, désormais filtrés | Option `-Pn` (J11) |
| 5 | Scan IPv6 de 201 s | Avec DROP, chaque sonde attend l'expiration du délai | Normal ; c'est la preuve même du filtrage |
| 6 | Journal `IN-DROP` saturé par 192.168.1.10 → 255.255.255.255:6667 et le NetBIOS de Windows | Diffusions permanentes du réseau domestique | `meta pkttype { broadcast, multicast } drop` placé après R7 (J12) |
| 7 | Première insertion de cette règle sans effet | Commande `sed` tronquée au collage, interprétée comme un commentaire | `sed` plus court, puis vérification par `grep` et `nft list` |
| 8 | **Routeur injoignable après une pause** (« No route to host ») | Mise en veille du PC : le pont VirtualBox sur la carte USB Ethernet est rompu. Les VM en pont n'obtiennent plus de bail (169.254.x.x) | Diagnostic par élimination (J16, C20 à C24) : pare-feu vidé (pas d'effet), témoin `poste-salle` (même symptôme), adresse fixe (ARP sans réponse). Réinitialisation d'Ethernet 2 et redémarrage des VM en pont |
| 9 | Retour arrière inattendu sur `web-wp` | Minuterie non annulée après les tests | Exploité comme test de restauration (section 10) |
| 10 | `ssh -J` lancé depuis le routeur, `scp` lancé depuis `client-ssir` | Commandes tapées sur la mauvaise machine | `Permission denied (publickey)` et le blocage du `scp` confirment R8 et la politique par clé ; commandes relancées depuis WSL |

## 12. Réponses aux questions de l'énoncé

**1. Quelle interface est connectée à la salle ? Laquelle dessert le LAN SSIR ?**

`enp0s3` (rôle de `eth1`) est reliée à la salle : 192.168.1.27/24 et une IPv6 globale. `br0` (192.168.51.1/24, port `enp0s8`) dessert le LAN SSIR.

**2. Quels processus écoutent, et sur quelles adresses ?**

- `sshd` écoute sur TCP 22, sur **toutes** les adresses (0.0.0.0 et [::]) : il est donc exposé côté salle et en IPv6 ;
- `dnsmasq` écoute sur 53 (TCP et UDP) sur 192.168.51.1, 127.0.0.1, ::1 et fe80%br0, et sur 67/udp limité à `br0` : il ne sert que le LAN.

**3. Le routage IPv4 est-il actif ?**

Oui : `net.ipv4.ip_forward = 1`, et les compteurs FORWARD sont non nuls. L'IPv6 n'est pas routé (`forwarding = 0`). Le risque IPv6 porte donc sur les services du routeur lui-même (INPUT), pas sur le transit.

**4. Quels mécanismes assurent la publication du site Web ?**

- un **DNAT** en PREROUTING : TCP 80 arrivant par `enp0s3` et adressé au routeur est redirigé vers 192.168.51.10:80 ;
- une **autorisation FORWARD** vers le proxy sur le port 80 ;
- le **MASQUERADE** pour la sortie du LAN ;
- le tout est appliqué au démarrage par le service `nat-ssir`. Il est remplacé au TP7 par `nftables.service`.

**5. Pourquoi une connexion DNAT ne se manifeste-t-elle pas comme un port en écoute dans `ss` ?**

`ss` ne liste que les sockets ouverts par des programmes locaux. Un paquet soumis au DNAT n'est jamais remis à un programme du routeur : sa destination est réécrite, puis il est **transmis** (FORWARD) au proxy. Aucun processus n'écoute sur le port 80 du routeur, et pourtant Nmap le voit ouvert, avec la signature « nginx » du proxy. C'est la différence entre un port **en écoute** et un port **accessible**.

**6. iptables utilise-t-il le backend nf_tables ou legacy ? Pourquoi le vérifier ?**

C'est le backend **nf_tables** (`iptables v1.8.11 (nf_tables)`) : les règles iptables apparaissent d'ailleurs dans `nft list ruleset`, avec la mention « managed by iptables-nft ». Il faut le vérifier pour deux raisons :

- éviter **deux jeux de règles concurrents**, dont l'ordre d'évaluation serait difficile à maîtriser ;
- savoir quoi supprimer lors de la migration. Le `flush ruleset` du nouveau fichier retire les tables héritées. Avec le backend legacy, il aurait aussi fallu vider iptables séparément.

**Distinguer INPUT, FORWARD et OUTPUT (section 4.7).**

- Les règles **INPUT** ont fermé SSH à la salle et à l'IPv6 : c'était le principal défaut (A1 à A3).
- Les règles **FORWARD** ont fermé l'accès direct au proxy (A5).
- Les règles **NAT** ne valent pas autorisation : sans R4 dans FORWARD, le DNAT seul ne laisserait rien passer.

## 13. Limites et pistes d'amélioration

- **La DMZ n'est pas un segment séparé.** Le filtrage local du proxy et du serveur compense en partie. Une vraie isolation demanderait un VLAN ou une troisième interface du routeur, ce qui est hors périmètre selon l'énoncé.
- **Une adresse IP n'est pas une identité.** R1 repose sur 192.168.1.25, attribuée par le DHCP de la Livebox. Deux mesures sont à prévoir : **réserver cette adresse** dans la Livebox, et garder la clé SSH comme vraie protection, le filtrage n'étant qu'une seconde barrière.
- **Bail DHCP du routeur côté salle.** Avec INPUT en DROP, un renouvellement normal passe par le suivi d'état. Une demande complète, en diffusion, dépend de la réponse de la Livebox. Ce cas n'a pas posé problème au redémarrage, mais une règle explicite `udp sport 67 udp dport 68` sur `enp0s3`, ou une adresse fixe, rendrait ce point déterministe.
- **OUTPUT en ACCEPT** sur les trois machines : on pourrait restreindre les sorties (DNS, HTTP/HTTPS vers les dépôts, SSH du bastion).
- **`nas-nc`** est hors progression principale et n'a pas reçu de filtrage local. La même logique que `web-wp` s'appliquerait : 80 depuis le proxy, 22 depuis le routeur.
- **Durcissement SSH complémentaire** proposé par Lynis : `MaxAuthTries 3`, `LogLevel VERBOSE`, et `AllowTcpForwarding no` sur le proxy et le serveur (mais pas sur le routeur).
- **HTTP en clair** entre la salle et le proxy : passer en HTTPS, comme suggéré au TP6.

## 14. Contenu du dépôt

```text
.
├── README.md                              documentation technique (ce fichier)
├── configs/
│   ├── commun/10-cle-uniquement.conf      SSH par clé uniquement (3 machines)
│   ├── rt-ssir/
│   │   ├── nftables.conf                  politique du routeur (INPUT, FORWARD, NAT)
│   │   ├── retour-arriere.sh              retour à l'état du TP6
│   │   ├── nat-ssir.sh.tp6                ancien script iptables (référence)
│   │   └── nat-ssir.service.tp6           ancien service (désactivé)
│   ├── dmz-nginx/
│   │   ├── nftables.conf                  filtrage local du proxy (P1 à P6)
│   │   └── retour-arriere.sh
│   └── web-wp/
│       ├── nftables.conf                  filtrage local du serveur Web (W1 à W5)
│       └── retour-arriere.sh
├── scripts/
│   ├── activer_avec_filet.sh              activation avec minuterie de retour arrière
│   ├── controle_ssh_cle.sh                tests positif et négatif SSH (WSL)
│   ├── collecte_preuves_tp7.sh            collecte sur chaque VM
│   └── rapatrier_preuves.sh               rapatriement vers le PC (WSL)
└── preuves/
    ├── PREUVES.md                         index des preuves et correspondance avec les livrables
    ├── journaux/                          sorties de commandes (J01 à J22)
    ├── captures/                          captures d'écran (C01, C20 à C24, C30a à C30f)
    └── fichiers-bruts/                    fichiers rapatriés des VM (règles, Lynis, nmap -oN)
```
