# Quiz DFIR – Cas 38413 « A Contagious Interview »

**Poste :** `ooooooint14c1` (domaine `domain-HY`) · **Compte :** `Justice.Cooper` · **IP interne :** `10.230.181.103`
**Date :** 2025-11-20 · **Fuseau :** toutes les heures sont en **UTC** (`@timestamp` en `Z`, cohérent avec les heures de l'énoncé : 15 h 58, 15 h 59…)

**Index Elastic utilisés :**

| Index | Contenu |
|---|---|
| `case-windows-38413` | Sysmon + Security (4688) |
| `case-network-zeek` | Zeek (http, dns, conn…) |
| `case-network-suricata` | Alertes Suricata |

Toutes les requêtes sont en **ES|QL** (Discover → ES|QL). Plage de temps conseillée : 2025-11-20 14:00 → 17:00 UTC.

---

## Résumé de l'attaque (pour s'y retrouver)

1. 15:47 – La victime clone un faux projet immobilier depuis GitHub (`InfiniGodsOrg`).
2. 15:48 – VS Code lance automatiquement `node ./public/fontawesome/fa-solid-400.woff2` : un **JS déguisé en police**.
3. 15:48 – Ce JS lance `npm install axios && node main.js` dans `%TEMP%\programx64`.
4. 15:49 – `main.js` récupère sa configuration sur **jsonkeeper.com** puis **api.npoint.io**, et lance **2 scripts obfusqués** (`node -e`) :
   - script 1 (PID 9312) : profil de l'hôte + **shell inversé socket.io** → C2 `216.126.237.99`
   - script 2 (PID 8632) : **vol de fichiers** (wallets, .env, clés…) → `216.126.237.99:1276/upload`
5. 15:49 – Téléchargement de `/pdown` (archive Python) sur le **2ᵉ C2** `88.218.0.78:1224`, extraction avec `tar`, lancement d'**InvisibleFerret** (`.nlq`, `way`, `pow`).
6. 15:50 – Géolocalisation via **ip-api.com**, persistance par `Windows Update Script.pyw` dans le dossier Démarrage.
7. 15:59 – `tmp.js` installe un **keylogger + capture d'écran** (`WinKeyServer.exe`).
8. 16:39 – Le shell inversé parcourt les disques, puis `C:\Users\deploy\Desktop`.
9. 16:40 – `taskkill /F /IM node.exe`.

---

## Q01 – Compte GitHub et début du clonage

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","4688") AND process.command_line LIKE "*InfiniGods*"
| KEEP @timestamp, event.code, process.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : `InfiniGodsOrg` — 2025-11-20 15:47:48**

Sysmon 1, PID 8948 : `git.exe clone https://github.com/InfiniGodsOrg/RealEstate_Marketplace.git c:\Users\Justice.Cooper\Documents\RealEstate_Marketplace` à 15:47:48.172.
> À noter : un premier clone, sur GitLab cette fois (`gitlab.com/technical-group/real-esate`), a eu lieu à 15:18:00. La question porte sur **GitHub**.

---

## Q02 – JavaScript déguisé en police

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","4688") AND process.command_line LIKE "*woff2*"
| KEEP @timestamp, event.code, process.pid, process.parent.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : `fa-solid-400.woff2` — 2025-11-20 15:48:43**

- 15:48:42.914 : `cmd.exe` (PID 636) lance `node ./public/fontawesome/fa-solid-400.woff2` (tâche automatique de VS Code).
- 15:48:43.685 : le processus `node` correspondant démarre (4688, PID 8532).

---

## Q03 – JS lancé avec Node.js après la fausse police, et paquet installé avant

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","4688") AND process.command_line LIKE "*main.js*"
| KEEP @timestamp, process.pid, process.parent.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : `main.js` — `axios`**

15:48:48.255, PID 904 (enfant de la fausse police, PID 9900) : `cd %TEMP%\programx64 && npm install axios && node main.js`. Le processus `node main.js` (PID 8384) démarre à 15:48:58.393.

---

## Q04 – Services de stockage JSON interrogés

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "22"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY dns.question.name, process.name
| SORT first_seen ASC
```

**Réponse : `jsonkeeper.com` puis `api.npoint.io`**

Requêtes DNS (Sysmon 22) émises par `node.exe` : `jsonkeeper.com` à 15:49:10.920, puis `api.npoint.io` à 15:49:15.875.

---

## Q05 – Paquet npm commun aux deux scripts obfusqués

**Requête** (on cherche les deux `node -e` et leur contenu)
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.pid IN (9312, 8632) AND process.name == "node.exe"
| KEEP @timestamp, process.pid, process.parent.command_line, process.command_line
```

**Réponse : `axios` — 2025-11-20 15:49:12**

Les deux scripts (`node -e`, PID 9312 et 8632) font tous deux appel à `axios`. Ils démarrent à 15:49:12.835 et 15:49:12.858. Avant cela, `axios` a été installé par `npm install --save axios request` à 15:48:58.554.
> ⚠️ « Première exécution » est ambigu. Si l'on attend l'heure de la **première installation d'axios**, c'est 15:48:48.255 (`npm install axios && node main.js`).

---

## Q06 – IP du premier C2 et familles Suricata

**Requête**
```esql
FROM case-network-suricata
| WHERE destination.ip == "216.126.237.99"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY rule.name, suricata.eve.alert.metadata.malware_family
| SORT first_seen ASC
```

**Réponse : `216.126.237.99` — `Nodster`, `OtterCookie`**

- `ETPRO MALWARE Nodster CnC Activity POST` (15:49:23.792)
- `ET MALWARE OtterCookie Host Profile Exfil` (15:49:24.082)

---

## Q07 – URL des POST HTTP du premier script obfusqué

**Requête**
```esql
FROM case-network-zeek
| WHERE destination.ip == "216.126.237.99" AND http.request.method IS NOT NULL
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY http.request.method, destination.port, url.path
| SORT first_seen ASC
```

**Réponse :**
1. `http://216.126.237.99/api/service/makelog`
2. `http://216.126.237.99/api/service/process/63ef6b5d8b400d4c97f4468d62b52fa2`

Les deux URL figurent dans la table de chaînes du script 1 et apparaissent dans Zeek (POST, port 80, à partir de 15:49:22). L'identifiant `63ef6b5d…` est une constante du script.

---

## Q08 – Commande de découverte du premier script

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.parent.pid IN (9312, 8632) AND @timestamp < "2025-11-20T15:55:00Z"
| KEEP @timestamp, process.pid, process.parent.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : `wmic computersystem get model,manufacturer`**

15:49:13.368, PID 8440, parent 9312 (script 1). Le script s'en sert pour détecter une machine virtuelle : il compare le résultat à vmware, virtualbox, qemu…

---

## Q09 – Paquet npm du shell inversé, IP:port

**Requête** : la même que Q08, complétée par Zeek
```esql
FROM case-network-zeek
| WHERE destination.ip == "216.126.237.99" AND url.path == "/socket.io/"
| KEEP @timestamp, http.request.method, destination.port
```

**Réponse : `socket.io-client` — `216.126.237.99:1271`**

15:49:14.360, PID 8044, parent 9312 : `npm install socket.io-client --save …`. Le script contient la chaîne `http://216.126.237.99:1271`, et Zeek montre les requêtes `/socket.io/` vers ce port à partir de 15:49:22.

---

## Q10 – URL des POST du second script

**Requête** : la même que Q07

**Réponse : `http://216.126.237.99:1276/upload`**

Chaîne présente dans le script 2 (PID 8632). Zeek compte 728 POST vers `/upload` sur le port 1276, entre 15:49:15 et 15:58:20.

---

## Q11 – Nombre de fichiers distincts envoyés

**Requête**
```esql
FROM case-network-zeek
| WHERE destination.ip == "216.126.237.99" AND destination.port == 1276 AND url.path == "/upload"
| STATS docs = COUNT(*), docs_avec_nom = COUNT(zeek.http.orig_filenames), noms_distincts = COUNT_DISTINCT(zeek.http.orig_filenames)
```

**Réponse : 150–250** (212 noms de fichiers distincts)

---

## Q12 – Commande de découverte du second script

**Requête** : la même que Q08

**Réponse : `wmic logicaldisk get name`**

15:49:14.413, PID 968, parent 8632 (script 2). Elle liste les lecteurs avant que le script les parcoure à la recherche de fichiers.

---

## Q13 – IP du deuxième C2 et famille Suricata

**Requête**
```esql
FROM case-network-suricata
| WHERE destination.ip == "88.218.0.78"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY rule.name, suricata.eve.alert.metadata.malware_family
| SORT first_seen ASC
```

**Réponse : `88.218.0.78` — `InvisibleFerret`**

`ET MALWARE InvisibleFerret CnC Activity (GET) M1/M2`, à partir de 15:50:04.

---

## Q14 – Première requête GET vers le deuxième C2

**Requête**
```esql
FROM case-network-zeek
| WHERE destination.ip == "88.218.0.78" AND http.request.method IS NOT NULL
| KEEP @timestamp, source.port, destination.port, http.request.method, url.path, zeek.http.resp_filenames, http.response.body.bytes
| SORT @timestamp ASC
```

**Réponse : `/pdown` — `p.zip`**

15:49:22.112, GET `http://88.218.0.78:1224/pdown`. La réponse (15:49:22.114, code 200) contient `p.zip` (`application/zip`, environ 51 Mo).
> Sur le disque, l'archive est enregistrée sous `%TEMP%\p2.zip` (voir Q26).

---

## Q15 – Les trois scripts Python (Windows 4688)

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "4688" AND @timestamp > "2025-11-20T15:49:00Z" AND process.name LIKE "python*"
| STATS first_seen = MIN(@timestamp), n = COUNT(*) BY process.command_line
| SORT first_seen ASC
```

**Réponse : `.nlq`, `way`, `pow`**

| Heure | Commande |
|---|---|
| 15:49:58.565 | `C:\Users\Justice.Cooper\winrar\python.exe "C:\Users\Justice.Cooper/.nlq"` |
| 15:50:04.225 | `…\python.exe C:\Users\Justice.Cooper\.n2/way` |
| 15:50:04.898 | `…\python.exe C:\Users\Justice.Cooper\.n2/pow` |

Le Python est un interpréteur portable caché dans un dossier `winrar`.

---

## Q16 – Service de géolocalisation

**Requête** : la même que Q04

**Réponse : `ip-api.com`**

Requête DNS (Sysmon 22) émise par `python.exe` à 15:50:07.333, juste après les scripts Python. Suricata enregistre aussi des connexions vers `208.95.112.1`.

---

## Q17 – URL du faux site immobilier local

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.command_line LIKE "*localhost*"
| KEEP @timestamp, process.pid, process.parent.pid, process.command_line
```

**Réponse : `http://localhost:5173/`**

15:58:19.03, `msedge.exe --single-argument http://localhost:5173/` (PID 6196). Son parent est le PowerShell PID 1416, lancé par `vite.js`.

---

## Q18 – Script Python de persistance

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "11" AND @timestamp > "2025-11-20T15:45:00Z"
  AND (file.extension == "py" OR file.path LIKE "*Startup*")
  AND NOT file.path LIKE "*winrar*" AND NOT file.path LIKE "*node_modules*"
| KEEP @timestamp, process.pid, process.name, file.path
| SORT @timestamp ASC
```

**Réponse : `C:\Users\Justice.Cooper\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Windows Update Script.pyw`**

Fichier créé (Sysmon 11) par `python.exe` PID 8996 à 15:50:25.295, puis réécrit à 15:52:37.

---

## Q19 – Nouveau JS lancé avec la même séquence npm

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","4688") AND process.command_line LIKE "*tmp.js*"
| KEEP @timestamp, process.pid, process.parent.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : `tmp.js`**

15:59:12.914, PID 8128, parent 8384 (`node main.js`) : `cd %TEMP% && npm install axios && node tmp.js`. Le processus `node tmp.js` (PID 4548) démarre à 15:59:19.652.

---

## Q20 – Les trois paquets npm de collecte

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.command_line LIKE "*node-global-key-listener*"
| KEEP @timestamp, process.pid, process.parent.pid, process.command_line
```

**Réponse : `node-global-key-listener`, `screenshot-desktop`, `sharp`**

15:59:20.22, PID 1096 (parent 4548 = `tmp.js`) : `npm install --save node-global-key-listener screenshot-desktop sharp …`

---

## Q21 – Exécutable de collecte dans node_modules\…\bin *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","5") AND process.executable LIKE "*WinKeyServer*"
| KEEP @timestamp, event.code, process.pid, process.parent.pid, process.entity_id
| SORT @timestamp ASC
```

**Réponse : `WinKeyServer.exe` — paquet `node-global-key-listener` — 2025-11-20 15:59:34.448**

**Preuve :** Sysmon 1 à 15:59:34.448, PID 7412, parent 4548 (`node tmp.js`). Image : `C:\Users\JUSTIC~1.COO\AppData\Local\Temp\node_modules\node-global-key-listener\bin\WinKeyServer.exe`.

---

## Q22 – Second lancement, délai, et preuve de capture *(départage)*

**Requête** : la même que Q21

**Réponse : second lancement à 16:02:43.650 (PID 5224) → délai de 3 min 09,202 s (189,202 s). Non, cela ne prouve pas une capture effective.**

**Preuve et justification :**
- Sysmon 1 : 15:59:34.448 (PID 7412) puis 16:02:43.650 (PID 5224). Calcul : 16:02:43.650 − 15:59:34.448 = 189,202 s.
- Un événement de création de processus prouve seulement que le keylogger a **démarré**. Rien n'atteste des frappes réellement enregistrées : aucun fichier de log de frappes n'est vu, et aucun envoi n'est relié à WinKeyServer. Les deux processus s'arrêtent à 16:40:16.641 (Sysmon 5).
- Les POST `/keys` vers 88.218.0.78 (à partir de 15:50:09) viennent d'InvisibleFerret, pas de WinKeyServer. Ils ne suffisent pas à attribuer une capture.

---

## Q23 – Parent commun à PowerShell et à `net use` (15:58) *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.parent.pid == 7668
  AND @timestamp > "2025-11-20T15:57:00Z" AND @timestamp < "2025-11-20T15:59:00Z"
| KEEP @timestamp, process.pid, process.command_line, process.parent.command_line, process.parent.entity_id
```

**Réponse : PID 7668 — script `vite.js` (`node "…\RealEstate_Marketplace\node_modules\.bin\..\vite\bin\vite.js"`) — champ `ParentProcessGuid` (`process.parent.entity_id`)**

**Preuve :**
- 15:58:04.204 : `cmd.exe /c "net use"` (PID 2332).
- 15:58:04.687 : `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Enc…` (PID 1416).
- Les deux ont le même `ParentProcessGuid` = `{f0321995-3a8a-691f-7a0b-000000000800}`. Contrairement au PID, ce GUID est unique, ce qui écarte toute confusion liée à la réutilisation des PID.

---

## Q24 – Parent commun des deux scripts obfusqués *(départage)*

**Requête** : la même que Q05

**Réponse : PID 8384 — `node main.js` — écart de 23 ms**

**Preuve :** Sysmon 1 : script 1 (PID 9312) à 15:49:12.835, script 2 (PID 8632) à 15:49:12.858, tous deux avec `process.parent.pid` = 8384. Calcul : 858 − 835 = **23 ms**.

---

## Q25 – Fichier JavaScript supprimé à 15:58:25 *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("23","26") AND @timestamp >= "2025-11-20T15:58:25Z" AND @timestamp < "2025-11-20T15:58:26Z"
| KEEP @timestamp, event.code, process.pid, process.name, file.path, sysmon.file.archived
| SORT @timestamp ASC
```

**Réponse : `.prettierrc.js` (premier fichier supprimé) — PID 5628 (`node.exe`) — champ `Archived` (`sysmon.file.archived`) = `true`**

**Preuve :**
- Sysmon 23 (FileDelete) à 15:58:25.073 : `C:\Users\Justice.Cooper\Documents\RealEstate_Marketplace\node_modules\.encoding-qAWTFruO\.prettierrc.js`.
- `Archived = true` signifie que Sysmon a **conservé une copie** du fichier supprimé dans son répertoire d'archive. Avec un EID 26 (FileDeleteDetected) ou `false`, il n'y aurait pas de copie.

> ⚠️ Pendant cette même seconde, le même PID 5628 supprime **22** fichiers .js (`encoding.js`, `socks…\index.js`…). Il s'agit du nettoyage des dossiers temporaires par npm. Si la réponse attendue est un autre fichier, le PID et le champ restent les mêmes.

---

## Q26 – Programme qui extrait l'archive *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE @timestamp >= "2025-11-20T15:49:36Z" AND @timestamp <= "2025-11-20T15:49:38Z"
  AND (process.name == "tar.exe" OR process.command_line LIKE "*tar -xf*")
| KEEP @timestamp, event.code, process.pid, process.parent.pid, process.command_line, file.path
| SORT @timestamp ASC
```

**Réponse : `tar.exe`, PID 2684 — destination `C:\Users\Justice.Cooper`**

**Preuve :**
- 15:49:37.00 : `cmd.exe` PID 3300 (parent 8384) lance `tar -xf C:\Users\JUSTIC~1.COO\AppData\Local\Temp\p2.zip -C C:\Users\Justice.Cooper`.
- Événement distinct qui atteste l'écriture : **Sysmon 11** (FileCreate) à 15:49:37.580 par `tar.exe` PID 2684, qui crée `C:\Users\Justice.Cooper\winrar\Lib\abc.py`. D'autres fichiers suivent : `aifc.py`, `argparse.py`…

---

## Q27 – Corrélation Sysmon 3 (PID 9964) ↔ GET Zeek *(départage)*

**Requêtes**
```esql
FROM case-windows-38413
| WHERE event.code == "3" AND process.pid == 9964
| KEEP @timestamp, process.name, source.port, destination.ip, destination.port
| SORT @timestamp ASC
```
```esql
FROM case-network-zeek
| WHERE source.port == 50664 AND destination.ip == "88.218.0.78"
| KEEP @timestamp, http.request.method, url.path
```

**Réponse : port source `50664` — GET `/payload/6/818` — délai de 123 ms**

**Preuve :**
- Sysmon 3 à 15:50:03.860 : `python.exe` PID 9964, `10.230.181.103:50664 → 88.218.0.78:1224`.
- Zeek HTTP à 15:50:03.983 : `GET /payload/6/818` avec le même port source 50664. Calcul : 983 − 860 = 123 ms.

**Ce qui manque pour une attribution certaine :** Zeek ne connaît pas le processus. La corrélation repose seulement sur le port source et l'heure, et les deux capteurs ont des horloges différentes. Il faudrait le 5-tuple complet sur la même connexion, idéalement le `community_id`, ou un journal hôte qui relie la socket à la requête HTTP (EDR/ETW). Il faudrait aussi exclure toute réutilisation du port et toute traduction d'adresse (NAT).

---

## Q28 – Documents Zeek vs fichiers distincts (Q11) *(départage)*

**Requête** : la même que Q11

**Réponse : 728 documents Zeek HTTP (POST `/upload`, port 1276), dont 719 avec un nom de fichier, contre 212 noms distincts. Champ agrégé : `zeek.http.orig_filenames` (COUNT_DISTINCT).**

**Limites de la mesure :**
- Un nom n'identifie pas un fichier : deux `package.json` situés dans des dossiers différents comptent pour un seul nom.
- Un même fichier renvoyé plusieurs fois (nouvelles tentatives) compte plusieurs documents.
- 9 documents n'ont pas de nom de fichier : multipart non analysé ou flux tronqué.
- `COUNT_DISTINCT` est une approximation (HyperLogLog), même si elle est exacte à ce volume.
- Zeek ne voit que le trafic HTTP en clair capturé : rien ne garantit qu'il n'y a pas eu d'autres envois.

---

## Q29 – Commandes `dir` entre 16:39:50 et 16:40:13 *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code == "1" AND process.command_line LIKE "*dir *"
  AND @timestamp >= "2025-11-20T16:39:50Z" AND @timestamp <= "2025-11-20T16:40:14Z"
| KEEP @timestamp, user.name, user.domain, process.pid, process.parent.pid, process.command_line
| SORT @timestamp ASC
```

**Réponse : profil `deploy` — sous-dossier `Desktop` — commandes exécutées sous le compte `domain-HY\Justice.Cooper`**

**Preuve :** séquence lancée par le shell inversé (parent PID 9312) :

| Heure | Commande |
|---|---|
| 16:39:50.189 | `dir "C:\"` |
| 16:39:52.625 | `dir "C:\Users\"` |
| 16:39:58.209 | `dir "C:\Users\deploy\"` |
| 16:40:10.744 | `dir "C:\Users\deploy\Desktop\"` |
| 16:40:12.42 | `dir "C:\Users\deploy\"` |

Le champ `user.name` vaut `Justice.Cooper` : l'attaquant consulte le profil d'un **autre** utilisateur (`deploy`) avec le compte de la victime.

---

## Q30 – Arrêt forcé de Node.js *(départage)*

**Requête**
```esql
FROM case-windows-38413
| WHERE event.code IN ("1","5") AND @timestamp >= "2025-11-20T16:40:16Z" AND @timestamp <= "2025-11-20T16:40:20Z"
| KEEP @timestamp, event.code, process.pid, process.executable, process.command_line
| SORT @timestamp ASC
```

**Réponse : `taskkill /F /IM node.exe` — `esbuild.exe` (PID 8944) se termine 453 ms après — non, on ne peut pas conclure que tous les Node.js se sont arrêtés.**

**Preuve :**
- 16:40:16.148 : Sysmon 1, `cmd.exe /c "taskkill /F /IM node.exe"` (PID 2052, parent 9312), puis `taskkill.exe` (PID 476) à 16:40:16.207.
- 16:40:16.601 : Sysmon 5, fin de `…\RealEstate_Marketplace\node_modules\@esbuild\win32-x64\esbuild.exe` (PID 8944). Calcul : 601 − 148 = **453 ms**.
- 16:40:16.641 : les deux `WinKeyServer.exe` (PID 7412 et 5224) se terminent aussi.
- **Aucun Sysmon 5 pour `node.exe`** n'apparaît dans cette fenêtre, et la commande est elle-même lancée par un `node.exe` (PID 9312). On ne peut donc pas affirmer que tous les processus Node.js se sont arrêtés, ni que la persistance Python a cessé.

---

## Points d'incertitude à relire

| Question | Point |
|---|---|
| **Q05** | Sens de « première exécution » : 15:49:12 (scripts obfusqués) ou 15:48:48 (`npm install axios`). |
| **Q14** | Zeek nomme le fichier `p.zip`, alors que le disque contient `p2.zip`. |
| **Q25** | 22 fichiers .js sont supprimés dans la même seconde ; le premier est `.prettierrc.js`. |
