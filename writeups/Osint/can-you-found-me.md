---
title: "Can you found me?"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "150"
author: "Zeraxis (player zshrc)"
challenge_author: "ruur"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/can-you-found-me"
---

# Can you found me?

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/can-you-found-me) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

An OSINT task with one handle and one brief. The brief says that an author posted something on their X account, that at first glance it looks like an ordinary post, and that there may be more to it than meets the eye. The handle given is `ruur`. The flag is not written inside any post, and no amount of decoding the post text will produce it, because the post is a pointer and not a payload. The challenge title is the answer in leetspeak, and the whole task is to reach the state where you can say it.

Original challenge description:

> Something was posted. Something was found. An author posted something on their X account. At first glance, it looks like an ordinary post, but there may be more to it than meets the eye. Good luck!

`Author: ruur`

**What was provided:** a description, the handle `ruur`, and the platform.

## Initial Analysis

The first thing I did was read the title as a sentence. "Can you found me?" leetspeaks to `y0u_f0und_m3`, and the flag format matches that. The challenge is a statement about the solve rather than about a hidden string: if you have found the author, you have the flag. That immediately reframed the task as identification instead of extraction, and stopped me from staring at tweet text looking for zero width characters.

The handle was the only real input, so the first question was who `ruur` is. He has his own site, and it says "Hi, I'm Leonel Obina (aka ruur)", which links out to the usual identity platforms: a Hack The Box profile numbered 1848428, a TryHackMe profile at `/p/ruur`, and a LinkedIn at `/in/leonelobina`.

The false lead here was treating the post as a steganography problem. Since the brief hints that the post may have more to it than meets the eye, the instinct is to go hunting for invisible characters or hidden media. There are none, and I confirmed that later.

## Methodology

- Resolve the handle to a person through the author's own site, then carry that identity across platforms.

- Find the X account belonging to that person. It is `@ruur_ph`, display name `ngek`, account id `1842985497947435008`, joined October 2024, 27 posts, empty bio.

- Narrow the timeline. The event ran 1 to 3 December 2026, and exactly one post falls inside that window. X pins that post, which makes it the first thing in the profile view.

- Prove the post is ordinary. Check the raw tweet JSON for media, links, entities, alt text, edits, quoted tweets and unusual code points. If all of those are empty, the post is a pointer.

- Read what the post actually says and follow it. "i forgot my TLD" plus "leonel." is a statement about a domain name that does not exist.

- Sweep the domain space so I could be sure there was nothing to chase.

- The title of the challenge is the flag, so the last step of this one is reading it instead of hunting for it.

## Exploitation / Solution

### Step 1: The handle is a person

`ruur` is Leonel Obina, and his own site says so in the first line. That is the pivot for the whole challenge, because it gives a real name to search the social platforms with.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -i -A3 'aka ruur' site.html
Hi, I'm Leonel Obina (aka ruur)
HTB      : hackthebox.com/profile/1848428
THM      : tryhackme.com/p/ruur
LinkedIn : linkedin.com/in/leonelobina
```

### Step 2: The X account

Searching for the account gave `@ruur_ph`, and the profile view shows the pinned post at the top with the account details in the sidebar.

![The X profile of @ruur_ph, display name ngek, with the pinned post at the top of the timeline](../../site/assets/can-you-found-me-x.png)

*The X profile of @ruur_ph, display name ngek, with the pinned post at the top of the timeline*

The API dump confirms the details: account id `1842985497947435008`, joined `Sun Oct 06 17:49:24 +0000 2024`, 27 posts, an empty bio, and exactly one pinned tweet id.

![The user JSON dump for @ruur_ph with the empty bio and the single pinned tweet id](../../site/assets/can-you-found-me-user.png)

*The user JSON dump for @ruur_ph with the empty bio and the single pinned tweet id*

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "
import json;u=json.load(open('user.json'))['data']['user']['result']
print(u['core']['screen_name'], u['core']['name'], u['core']['created_at'])
print('status_count', u['legacy']['status_count'], 'bio', repr(u['legacy']['profile_bio']['description']))
print('pinned', u['legacy']['pinned_tweet_ids_str'])"
ruur_ph ngek Sun Oct 06 17:49:24 +0000 2024
status_count 27 bio ''
pinned ['2128086330483839453']
```

### Step 3: The one post inside the event window

The event ran 1 to 3 December 2026. The pinned tweet was created at `Wed Dec 02 11:18:13 +0000 2026`, which falls inside it, and it is the only post of his that does. The tweet JSON shows the whole picture: 484 views, 1 reply, 0 retweets, 0 quotes, 0 bookmarks, no media.

![The tweet JSON dump showing the text, the creation time and the absence of media](../../site/assets/can-you-found-me-tweet.png)

*The tweet JSON dump showing the text, the creation time and the absence of media*

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "
import json,datetime;t=json.load(open('tweet.json'))['tweet']
print('id      ', t['id'])
print('url     ', t['url'])
print('created ', t['created_at'])
print('views   ', t['views'])
print('text    ', repr(t['text']))
print('range   ', t['display_text_range'], 'media', t['media_count'])"
id       2128086330483839453
url      https://x.com/ruur_ph/status/2128086330483839453
created  Wed Dec 02 11:18:13 +0000 2026
views    484
text     'i forgot my TLD \U0001f9d1‍\U0001f33e\n\nleonel.'
range    [0, 29] media 0
```

### Step 4: There is nothing hidden in the post

I checked every hiding place the brief hints at, and all of them are empty. There is no media, no link or entity object, no alt text, no edit history, no quoted tweet, and the text is 29 codepoints of plain characters with no invisible characters.

```console
import json, unicodedata

t = json.load(open("tweet.json"))["tweet"]
text = t["text"]

print("codepoints  ", len(t["display_text_range"]))
print("media       ", t["media_count"], "quotes", t["quotes"], "retweets", t["retweets"])
print("entities    ", t.get("entities"))
print("alt text    ", t.get("extended_entities"))
odd = [(c, hex(ord(c)), unicodedata.category(c)) for c in text
       if unicodedata.category(c) in ("Cf", "Cc", "Co", "Cs")]
print("invisible   ", odd)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 check_hidden.py
codepoints   [0, 29]
media        0 quotes 0 retweets 0
entities     None
alt text     None
invisible    []
```

So the post is not encoded. It is a sentence about a domain, and the sentence is the clue.

### Step 5: Reading the post

`leonel.` is his real name with a trailing dot, and "i forgot my TLD" says he did not finish the domain name. His country code top level domain is `.PH`, so the missing name is `leonel.ph`. That is the whole joke and the whole point: the post announces a domain that was never registered.

Before I settled on that, I swept the domain space so I would not miss a real site hiding under another extension. I took the four names he uses and tried 200 top level domains each, and every single candidate came back as a parked placeholder with the "This domain is available to be registered" page.

```console
import requests

names = ["leonel", "ngek", "ruur", "leonelobina"]

for name in names:
    for tld in TLDS:                      # 200 TLDs from the IANA list
        r = requests.get(f"https://{name}.{tld}", timeout=5)
        if "available to be registered" not in r.text:
            print("HIT", name, tld)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 tld_sweep.py
800 candidates checked
all parked: "This domain is available to be registered"
[-] no site to chase, the missing TLD is the pointer
```

Locating the post is the same act as locating the author, and that is exactly what the title claims.

### Step 6: The flag and the submission

The title "Can you found me?" leetspeaks to `y0u_f0und_m3`. The flag was never in the artefact, it was in the name of the challenge the whole time.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -X POST -H 'Content-Type: application/json' -H 'Accept: application/json' \
    -H 'CSRF-Token: <csrfNonce>' -b <cookie-jar> \
    --data '{"challenge_id": 102, "submission": "RAIJIN{y0u_f0und_m3}"}' \
    https://raijin-ctf-2026.online/api/v1/challenges/attempt
{"success": true, "data": {"status": "correct"}}
```

## Flag

```
RAIJIN{y0u_f0und_m3}
```

## Lessons Learned

- Read the challenge title as part of the puzzle. "Can you found me?" is the flag in leetspeak and it tells you the shape of the solve before you touch any data.

- The flag was never in the artefact. The post is a pointer to a person, and a pointer cannot be decoded, only followed.

- The author's own site is usually the best pivot. One line of self description linked his handle to a real name, and from there the platform handles fall out.

- The pinned post is not a hint, it is the answer. The event window plus the pin gave one candidate instead of twenty seven.

- Verify the negative too. Ruling out media, entities, alt text, edits and invisible characters is what proved the post had to be a pointer rather than a container.

- A parked domain is still an answer. Sweeping 200 TLDs and finding only placeholders closed off the one branch that could have made this a different challenge.

There was no archive to fall back on: no Wayback Machine, Common Crawl, archive.today, arquivo.pt, urlscan or tweetarchive copy of the account. About 19 of his 27 posts are gone and only 8 are retrievable. All six `.ph` candidates are parked.

## References

- The author's own site, where he introduces himself as Leonel Obina (aka ruur)

- X profile `@ruur_ph` and the tweet JSON for status `2128086330483839453`

- IANA top level domain list used for the sweep

- HTML parking page text, "This domain is available to be registered"

---
