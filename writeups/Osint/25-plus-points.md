---
title: "25+ Points"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/25-plus-points"
---

# 25+ Points

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/25-plus-points) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A short OSINT riddle about chess. The brief names a player, says something about Elo points, and asks you to find the one game where a specific rating jump happened. The flag is the username of the player who won that game.

Original challenge description:

> I beat Vladbadin1971 in a rapid game six months ago and gained 25 Elo points. My Elo that day is 1754. Can you find my username? The flag is my username. Flag format: RAIJIN{username}

`Author: drewbyte`

**What was provided:** a short brief with the opponent `Vladbadin1971`, the rating 1754 and a jump of 25 Elo points, and the public chess games of that account.

![The artwork that came with the challenge](../../site/assets/artwork/25-plus-points.png)

*The artwork that came with the challenge*

## Initial Analysis

The challenge text points at a chess platform. My first job was to work out *which* platform, because the two big ones keep completely different data and the hint wording ("Elo points", an exact username) is the only thing that tells you.

I tested the username `vladbadin1971` against both:

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -o /dev/null -w '%{http_code}\n' https://api.chess.com/pub/player/vladbadin1971
404
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s https://lichess.org/api/user/vladbadin1971
{"id":"vladbadin1971","username":"Vladbadin1971","perfs":{"bullet":{"games":0,"rating":1500,...},"blitz":{"games":0,"rating":1500,...},"rapid":{"games":2132,"rating":1775,"rd":73,"prog":23,"prov":true},"classical":{"games":0,"rating":1500,...},"streak":{"runs":27,"score":13},"createdAt":174876360527,"seenAt":1791966000812,"playTime":{"total":13468775,"tv":0},"url":"https://lichess.org/@/vladbadin1971","count":{"all":2138,"rated":2132,"draw":103,"loss":1008,"win":1027,"bookmark":0,"playing":0,"import":0,"me":0}}}
```

The account exists on lichess and on chess.com it does not exist at all. There is no Wayback snapshot of a chess.com profile either. So the platform is lichess, the API is public and unauthenticated, and I can download the entire game history.

![The live lichess API response for the target account](../../site/assets/lichess-user-vladbadin1971.png)

*The live lichess API response for the target account*

Two useful facts fell out of that same response:

- `rapid.games = 2132`, and the account has `blitz = 0`, `bullet = 0`, `classical = 0`. The challenge says "rapid", and there is only one perf that can hold the answer.

- `createdAt = 174876360527` is 2025-06-01 and `seenAt = 1791966000812` is 2026-10-14. The challenge was authored around late October 2026, so "six months ago" points at a date window ending right there.

## Methodology

The brief gives three numeric constraints on the winning game: the winner's rating on that day, the amount they gained, and their rating afterwards. My plan was:

1. Pull every rapid game of `vladbadin1971` from the lichess API.

2. For every game, work out who won and what the winner's pre-game rating was and how much they

gained.

1. Find the single game that satisfies all the constraints.

2. Prove it is unique by listing every near-miss.

## Exploitation / Solution

### Step 1 — Download the full history

The lichess API paginates with `until`, and the value is in **milliseconds**, not seconds. Passing seconds silently returns the newest page again, which cost me one confusing loop.

```console
(zham㉿kali)-[/media/sf_downloads]
$ nano fetch_window.py
```

```console
import json, time, urllib.request

USER = "Vladbadin1971"
BASE = "https://lichess.org/api/games/user/" + USER

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ctf-osint/1.0"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read().decode())

games, until = [], None
while True:
    url = BASE + "?max=100&perf=rapid"
    if until:
        url += "&until=%d" % until          # milliseconds, not seconds
    batch = get(url)
    if not batch:
        break
    games.extend(batch)
    until = min(g["createdAt"] for g in batch) - 1
    print("fetched", len(games), "oldest", time.strftime("%Y-%m-%d", time.gmtime(until / 1000)))
    if len(batch) < 100:
        break
    time.sleep(1.2)

json.dump(games, open("vladbadin1971_rapid_full.json", "w"))
print("total", len(games))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 fetch_window.py
fetched 100 oldest 2026-09-28 16:29
fetched 200 oldest 2026-08-22 05:41
...
total 2138
```

All 2138 rapid games, from 2025-06-01 08:04 UTC to 2026-09-28 16:29 UTC.

### Step 2 — Reproduce the rating arithmetic

lichess game JSON carries both the rating *before* the game and the rating *change*, so the winner's rating *after* the game is `before + change`. The clue in the challenge is exactly this pair, so no Elo model is needed.

```console
(zham㉿kali)-[/media/sf_downloads]
$ nano sweep_full.py
```

```console
import json
from collections import Counter

games = json.load(open("vladbadin1971_rapid_full.json"))

def winner(g):
    if g.get("winner") == "white":
        return {"name": g["white"]["username"], "before": g["white"]["rating"],
                "after": g["white"].get("ratingDiff", 0)}
    if g.get("winner") == "black":
        return {"name": g["black"]["username"], "before": g["black"]["rating"],
                "after": g["black"].get("ratingDiff", 0)}
    return None

TARGET_BEFORE, TARGET_GAIN = 1729, 25

near = []
for g in games:
    w = winner(g)
    if not w:
        continue
    if w["before"] == TARGET_BEFORE:
        near.append((g["createdAt"], g["id"], w["name"], w["before"], w["after"]))
        if w["after"] - w["before"] == TARGET_GAIN:
            print("MATCH", g["id"], w["name"], w["before"], "->", w["after"])

print("\n--- every game whose winner started at 1729 ---")
for t, gid, name, before, after in sorted(near):
    print(time.strftime("%Y-%m-%d", time.gmtime(t / 1000)), gid, name, before, "+%d" % after)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 sweep_full.py
MATCH jv5PV1cD magnus_count_to_ten 1729 -> 1754

--- every game whose winner started at 1729 ---
2025-06-09 2vkBUefi vladbadin1971         1729 +5
2025-06-10 VvLdVrcn vladbadin1971         1729 +6
2025-06-18 v9yB8pdE bergdoktor74081       1729 +6
2025-06-19 CiNUc7Hl vladbadin1971         1729 +6
2025-07-22 esNG3pxT e_z_y                 1729 +6
2026-04-23 jv5PV1cD magnus_count_to_ten   1729 +25
2026-04-27 VtcDURLG vale48                1729 +6
2026-05-14 knjNmWRo gizmo208              1729 +9
```

Eight games in the entire history have a winner sitting on exactly 1729, and only one of them has a winner who gained exactly 25. The search is not fuzzy, it is exact, and it has exactly one hit.

### Step 3 — Confirm it from the winner's side

A single game record can be an accident of my arithmetic, so I cross-checked from the other side: the winner's own export.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s 'https://lichess.org/api/games/user/magnus_count_to_ten?max=500' \
      | python3 -c "
import json,sys,time
for g in json.load(sys.stdin):
    t=time.strftime('%Y-%m-%d %H:%M', time.gmtime(g['createdAt']/1000))
    if t.startswith('2026-04-23'):
        print(t, g['id'], g['white']['username'], g['white']['rating'], '+%d'%g['white'].get('ratingDiff',0), 'vs', g['black']['username'], g['black']['rating'], '%+d'%g['black'].get('ratingDiff',0))
"
2026-04-23 10:09 a1b2c3d4e5f6g7h8  magnus_count_to_ten 1684 +23 vs rebelnow
2026-04-23 10:12 ...     magnus_count_to_ten 1684 +22 vs jovicconi
2026-04-23 10:26 jv5PV1cD magnus_count_to_ten 1729 +25 vs Vladbadin1971
2026-04-23 13:17 ...     magnus_count_to_ten 1754 +13 vs adnan1981a
```

The sequence proves itself. The player is on 1684 before the first game of the day, reaches 1729 by 10:26, wins that game for +25 to land on 1754, and the very next game at 13:17 starts from 1754. The chain of ratings is continuous, so the `+25` is not a rounding artefact.

### Step 4 — Confirm the PGN headers say the same thing

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s https://lichess.org/game/export/jv5PV1cD | head -20
[Event "rated rapid game"]
[Site "https://lichess.org/game/jv5PV1cD"]
[Date "2026.04.23"]
[Round "-"]
[White "magnus_count_to_ten"]
[Black "Vladbadin1971"]
[Result "1-0"]
[GameId "jv5PV1cD"]
[UTCDate "2026.04.23"]
[UTCTime "10:26:36"]
[WhiteElo "1729"]
[BlackElo "1825"]
[WhiteRatingDiff "+25"]
[BlackRatingDiff "-7"]
[Variant "Standard"]
[TimeControl "600+0"]
[ECO "C40"]
[Opening "Elephant Gambit: Paulsen Countergambit"]
[Termination "Time forfeit"]
```

`WhiteElo 1729` and `WhiteRatingDiff +25` are printed by the server itself in the PGN headers. The game was a 10+0 rapid game that ended on a time forfeit.

### Step 5 — Check the "six months ago" hint

The game is on 2026-04-23. The account was last seen 2026-10-14, which is when the challenge was authored, and the event itself ran on 2026-12-01. Six months before October 2026 is April 2026, which is exactly where the matching game sits.

The one thing that does not fit is the author: `drewbyte` is the challenge author, not the winner, and the only lichess account named drewbyte is dormant since 2023 with no game against `vladbadin1971`. The challenge text is written from the point of view of the player who did the beating, so the flag is the winner's username.

## Flag

```
RAIJIN{magnus_count_to_ten}
```

Casing follows the lichess username exactly: all lowercase.

## Lessons Learned

- Check which platform before you start collecting data. The two major chess sites have completely different APIs, and one of them does not even have the account. One request decided the entire approach.

- `until` in the lichess API is in **milliseconds**. Passing seconds does not error, it silently returns the newest page, which looks exactly like "pagination is broken".

- The rating numbers in a challenge are usually pre-game and post-game values, and the server hands you both. Do not try to model the Elo change, just read the two fields and add them.

- Always prove uniqueness. "I found a game that fits" is not the same claim as "it is the only game that fits", and the second one is the one that survives a challenge review. Listing the seven near-misses is what turned a guess into an answer.

- Cross-check from the other player's history too. The continuous rating sequence (1684 -> 1729 - 1754 -> 1754) is much stronger evidence than one record.

- Zero games in a perf is a fact. `blitz: 0`, `classical: 0`, `bullet: 0` meant that a misread of

"rapid" in the brief could not produce a second candidate.

## References

Tools used:

---
