# Fiche captures – cas 38413 (Contagious Interview)

**À faire :** pour chaque preuve ci-dessous, lancer la requête dans Elastic (Discover > mode ES|QL), période **2025-11-20 15:00 → 17:00 UTC**, puis faire une capture d'écran de la ligne demandée.

**Nom des fichiers :** `P01.png`, `P02.png` … `P30.png` (un par preuve).

**Index :** `case-windows-38413` (Sysmon et Security), `case-network-zeek`, `case-network-suricata`.

**Astuce :** si une preuve dit « Même requête que Pxx », une seule capture peut servir à plusieurs preuves : la renommer pour chacune.

---

## P1  (15:47:48.172 UTC, Sysmon 1)  →  `P01.png`
Commande git clone du dépôt InfiniGodsOrg/RealEstate_Marketplace.

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*github.com/InfiniGodsOrg*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.command_line | LIMIT 5
```

## P2  (15:48:42.914 UTC, Sysmon 1 / 4688)  →  `P02.png`
Lancement de node ./public/fontawesome/fa-solid-400.woff2 (faux fichier de police).

```
FROM case-windows-38413 | WHERE event.code IN ("1","4688") AND process.command_line.keyword LIKE "*fa-solid-400*" | SORT @timestamp ASC | KEEP @timestamp, event.code, process.pid, process.parent.name, process.command_line | LIMIT 10
```

## P3  (15:48:48.255 UTC, Sysmon 1)  →  `P03.png`
cd %TEMP%\programx64 && npm install axios && node main.js.

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*programx64*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.command_line, process.command_line | LIMIT 5
```

## P4  (15:48:58.554 UTC, Sysmon 1)  →  `P04.png`
main.js lance npm install --save axios request.

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*axios request*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.command_line, process.command_line | LIMIT 5
```

## P5  (15:49:10.920 UTC, Sysmon 22)  →  `P05.png`
Résolution DNS de jsonkeeper.com par node.

```
FROM case-windows-38413 | WHERE event.code == "22" AND dns.question.name == "jsonkeeper.com" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.executable, dns.question.name | LIMIT 5
```

## P6  (15:49:12.835 UTC, Sysmon 1)  →  `P06.png`
Premier script obfusqué node -e (PID 9312, socket.io-client).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.pid IN (9312, 8632) AND @timestamp >= "2025-11-20T15:49:00Z" AND @timestamp < "2025-11-20T15:50:00Z" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.pid, process.parent.command_line | LIMIT 5
```

## P7  (15:49:12.858 UTC, Sysmon 1)  →  `P07.png`
Second script obfusqué node -e (PID 8632, axios et form-data), lancé 23 ms après le premier.

```
Même requête que P6 : montrer la ligne PID 8632.
```

## P8  (15:49:13.368 UTC, Sysmon 1)  →  `P08.png`
wmic computersystem get model,manufacturer (enfant du PID 9312).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.parent.pid IN (9312, 8632) AND @timestamp >= "2025-11-20T15:49:12Z" AND @timestamp < "2025-11-20T15:49:20Z" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.pid, process.command_line
```

## P9  (15:49:14.360 UTC, Sysmon 1)  →  `P09.png`
npm install socket.io-client (enfant du PID 9312).

```
Même requête que P8 : montrer la ligne npm install socket.io-client.
```

## P10  (15:49:14.413 UTC, Sysmon 1)  →  `P10.png`
wmic logicaldisk get name (enfant du PID 8632).

```
Même requête que P8 : montrer la ligne wmic logicaldisk get name.
```

## P11  (15:49:15.875 UTC, Sysmon 22)  →  `P11.png`
Résolution DNS de api.npoint.io.

```
FROM case-windows-38413 | WHERE event.code == "22" AND dns.question.name == "api.npoint.io" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.executable, dns.question.name | LIMIT 5
```

## P12  (15:49:22.114 UTC, Zeek http)  →  `P12.png`
GET /pdown vers 88.218.0.78:1224, réception de p.zip.

```
FROM case-network-zeek | WHERE destination.ip == "88.218.0.78" AND url.original IS NOT NULL | SORT @timestamp ASC | KEEP @timestamp, source.port, http.request.method, url.original, zeek.http.resp_filenames | LIMIT 8
```

## P13  (15:49:24.082 UTC, Suricata)  →  `P13.png`
Alerte « ET MALWARE OtterCookie Host Profile Exfil » vers 216.126.237.99:1271.

```
FROM case-network-suricata | WHERE rule.name LIKE "*OtterCookie*" OR rule.name LIKE "*Nodster*" | SORT @timestamp ASC | KEEP @timestamp, source.ip, destination.ip, destination.port, rule.name
```

## P14  (15:49:37.005 UTC, Sysmon 1)  →  `P14.png`
tar -xf %TEMP%\p2.zip -C C:\Users\Justice.Cooper (cmd PID 3300, tar PID 2684).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*tar -xf*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.pid, process.command_line
```

## P15  (15:49:56.498 UTC, Sysmon 11)  →  `P15.png`
tar.exe (PID 2684) écrit C:\Users\Justice.Cooper\winrar\python.exe.

```
FROM case-windows-38413 | WHERE event.code == "11" AND process.pid == 2684 AND file.path LIKE "*python.exe" | KEEP @timestamp, process.pid, process.executable, file.path
```

## P16  (15:49:57.763 UTC, Zeek http)  →  `P16.png`
GET /client/6/818 vers 88.218.0.78:1224, réception de main6_818.py.

```
Même requête que P12 : montrer la ligne /client/6/818 (et /payload, /brow).
```

## P17  (15:49:58.565 UTC, Security 4688)  →  `P17.png`
python.exe C:\Users\Justice.Cooper/.nlq (premier script Python).

```
FROM case-windows-38413 | WHERE event.code == "4688" AND process.command_line.keyword LIKE "*winrar*python.exe*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.command_line | LIMIT 10
```

## P18  (15:50:04.225 UTC, Security 4688)  →  `P18.png`
python.exe ...\.n2/way (porte dérobée).

```
Même requête que P17 : montrer la ligne .n2/way.
```

## P19  (15:50:04.898 UTC, Security 4688)  →  `P19.png`
python.exe ...\.n2/pow (vol de données de navigateur).

```
Même requête que P17 : montrer la ligne .n2/pow.
```

## P20  (15:50:07.333 UTC, Sysmon 22)  →  `P20.png`
Résolution DNS de ip-api.com par python.exe.

```
FROM case-windows-38413 | WHERE event.code == "22" AND dns.question.name == "ip-api.com" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.executable, dns.question.name | LIMIT 5
```

## P21  (15:50:25.295 UTC, Sysmon 11)  →  `P21.png`
Création de Startup\Windows Update Script.pyw par python.exe (PID 8996).

```
FROM case-windows-38413 | WHERE event.code == "11" AND file.path LIKE "*Startup*Windows Update Script.pyw" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.executable, file.path | LIMIT 6
```

## P22  (15:50:27.864 UTC, Suricata)  →  `P22.png`
Alertes InvisibleFerret CnC Activity (GET / POST) vers 88.218.0.78:1224.

```
FROM case-network-suricata | WHERE rule.name LIKE "*InvisibleFerret*" | SORT @timestamp ASC | KEEP @timestamp, source.ip, destination.ip, destination.port, rule.name | LIMIT 10
```

## P23  (15:58:10.507 UTC, Sysmon 1)  →  `P23.png`
node app (PID 988) relance les deux scripts obfusqués (PID 5824 et 9344).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.pid IN (5824, 9344) | KEEP @timestamp, process.pid, process.parent.pid, process.parent.command_line
```

## P24  (15:58:19.038 UTC, Sysmon 1)  →  `P24.png`
Edge ouvre http://localhost:5173/ (fausse application).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*localhost:5173*" | KEEP @timestamp, process.pid, process.parent.name, process.command_line
```

## P25  (15:58:28.116 UTC, Zeek http)  →  `P25.png`
POST /api/service/makelog et /api/service/process/... vers 216.126.237.99:80.

```
FROM case-network-zeek | WHERE destination.ip == "216.126.237.99" AND http.request.method == "POST" AND destination.port == 80 | SORT @timestamp ASC | KEEP @timestamp, source.port, url.original | LIMIT 10
```

## P26  (15:59:20.225 UTC, Sysmon 1)  →  `P26.png`
npm install --save node-global-key-listener screenshot-desktop sharp (parent node tmp.js).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*node-global-key-listener*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.command_line, process.command_line | LIMIT 6
```

## P27  (15:59:34.448 UTC, Sysmon 1)  →  `P27.png`
Premier lancement de WinKeyServer.exe (PID 7412).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.executable LIKE "*WinKeyServer.exe" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.parent.pid, process.executable
```

## P28  (16:02:43.650 UTC, Sysmon 1)  →  `P28.png`
Second lancement de WinKeyServer.exe (PID 5224).

```
Même requête que P27 : montrer la deuxième ligne.
```

## P29  (16:08:10.564 UTC, Sysmon 1)  →  `P29.png`
cd %TEMP% && npm install axios && node tmp.js (nouvelle exécution).

```
FROM case-windows-38413 | WHERE event.code == "1" AND process.command_line.keyword LIKE "*node tmp.js*" | SORT @timestamp ASC | KEEP @timestamp, process.pid, process.command_line
```

## P30  (jusqu'à 15:58:20 UTC, Zeek http)  →  `P30.png`
728 POST /upload vers 216.126.237.99:1276, 212 noms de fichiers distincts.

```
FROM case-network-zeek | WHERE destination.ip == "216.126.237.99" AND destination.port == 1276 AND url.original == "/upload" | STATS documents = COUNT(*), noms_distincts = COUNT_DISTINCT(zeek.http.orig_filenames)
```
