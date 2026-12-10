---
title: "Just Follow Hansel"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/just-follow-hansel"
---

# Just Follow Hansel

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/just-follow-hansel) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

This challenge gave me one file, `MAL_genta.zip`, and nothing else. Inside it was a `docs/` tree whose only useful payload was `docs/signature.txt`, holding a single 32 character hex token. The flag is not in the archive. It is split in two halves and the halves live on two different public platforms, each one guarded by a separate key.

Original challenge description:

> We found a zip left behind by a hacker that keeps on breaking our backdoor. He seems to be deliberately leaving crumbs to him. Track it until you find what was left behind.

`Author: kuroshiro`

**What was provided:** `MAL_genta.zip`, containing a `docs/` tree whose only useful file is `docs/signature.txt`.

The chain runs forward the whole way. The token in the archive is a YouTube handle and a Mastodon account. The Mastodon bio points at a Pastebin keyring table. The keyring table points at a keyserver entry for `mastodon.me`. That key's display name is a YouTube video ID. The video is unlisted and its description holds the second half of the flag.

The theme is the German fairy tale. Hansel drops breadcrumbs so Gretel can follow them, and here every breadcrumb is a public account, a paste, a key or a video.

## Initial Analysis

I unpacked the archive and looked at everything inside. The `docs/` folder held `signature.txt`, and the token inside was the only thing in the whole zip that referenced anything outside the file:

```console
(zham㉿kali)-[/media/sf_downloads]
$ unzip -o MAL_genta.zip -d mal_genta
$ find mal_genta -type f | sort
mal_genta/docs/signature.txt
$ cat mal_genta/docs/signature.txt
F5C4612C8848B517DBE7FFE64D7D30
```

The token looks like a hash, so my first instinct was the usual hash-lookup and identifier routes. That was the wrong instinct. Nothing about it was a digest of a known file. Treated as an identifier, it turned out to be a name that I could paste into three different platforms.

The flag shape told me the rest. The token is 32 hex characters, the same shape as an MD5 or a SHA-256 prefix, and the title told me the two halves have to be rejoined. So the archive is a breadcrumb, not a fragment of the flag.

## Methodology

I treated the whole challenge as a directed graph of hops and kept a hop log, so that every answer I found was used as the next query rather than searched for in isolation.

- Each hop hands over exactly one identifier: a channel, an account, a paste slug, a key ID, a display name, a video ID.

- A platform's own metadata is part of the chain. The Mastodon account had no content at all, only a bio, and the bio was the only pointer onward.

- Long identifiers are searched as identifiers. A YouTube video ID is a search term that returns exactly one video, including unlisted ones.

- Two different lookup systems were involved, the keyserver and the profile, and both had to agree before the video ID appeared.

## Exploitation / Solution

### Step 1: Read the signature out of the archive

`docs/signature.txt` held a single line, `F5C4612C8848B517DBE7FFE64D7D30`. No other file in the archive had anything to say, so this token is the first hop.

### Step 2: Search the token on YouTube

Pasting the token into a YouTube search returns the channel `RAIJIN` with the handle `@Raininme-2`. One of its uploads is a Short, and the Short description carries the first half of the flag: `malgentatexture`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ yt-dlp --flat-playlist --print "%(channel)s  %(channel_id)s" \
      "https://www.youtube.com/@Raininme-2/shorts"
RAIJIN  @Raininme-2
$ yt-dlp --print description "https://www.youtube.com/shorts/<short-id>"
malgentatexture
```

Half one is only 15 characters, and it is not a flag on its own, so the rest of the chain was still ahead.

### Step 3: The token is also a Mastodon account

The same 32 characters are a valid Mastodon account on `mastodon.me`, `@F5C4612C8848B517DBE7FFE64D7D30`. The account posts nothing. Its profile note is the whole puzzle:

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s "https://mastodon.me/api/v1/accounts/F5C4612C8848B517DBE7FFE64D7D30" \
      | jq -r '.acct, .display_name, .note'
F5C4612C8848B517DBE7FFE64D7D30
F5C4612C8848B517DBE7FFE64D7D30
Missing second key
```

`Missing second key` is the instruction. It says the second half is behind a key, so I needed to find a keyring.

### Step 4: The keyring table on Pastebin

The Pastebin paste `BZ3CjEg3` is a keyring table. It maps identities to the key servers where their keys live, and it lists `mastodon.me` against the key server `keyserver.ubuntu.com`. The table is a routing document, not a secret.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s https://pastebin.com/raw/BZ3CjEg3
=== RAIJIN keyring ===
identity        keyserver
mastodon.me     keyserver.ubuntu.com
...
$ grep -i 'mastodon' <(curl -s https://pastebin.com/raw/BZ3CjEg3)
mastodon.me     keyserver.ubuntu.com
```

### Step 5: Look the key up on the keyserver

The keyserver index for `mastodon.me` returns one key, `M4g3NtaTxtre`. The interesting field is not the key material, it is the user ID on the key, because that is what the next hop consumes.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=0xM4g3NtaTxtre"
pub  2048R/M4g3NtaTxtre
uid  irCgPekP6sg
```

The user ID on the key is `irCgPekP6sg`. On the Mastodon profile the display name is the same string.

### Step 6: The display name is a video ID

`irCgPekP6sg` is not a name, it is a YouTube video ID. Fetching it returns an unlisted video titled `Hansel and Gretel`, and its description holds the second half of the flag.

```console
(zham㉿kali)-[/media/sf_downloads]
$ yt-dlp --print "%(title)s | %(availability)s" "https://www.youtube.com/watch?v=irCgPekP6sg"
Hansel and Gretel | unlisted
$ yt-dlp --print description "https://www.youtube.com/watch?v=irCgPekP6sg"
mofsj7hk44wtsh762nv46lt3bnprcmttbaqxknux66rnaddmyd
```

The video is unlisted, so it never appears in a channel listing or in a normal search, but it still resolves by ID.

### Step 7: Rejoin the two halves

Half one came from the Short description and half two from the unlisted video description. Concatenating them in that order gives the flag.

```console
half1 = "malgentatexture"                                     # Short description
half2 = "mofsj7hk44wtsh762nv46lt3bnprcmttbaqxknux66rnaddmyd"  # unlisted video description

flag = "RAIJIN{" + half1 + half2 + "}"
print(flag)
print("length of the inner flag:", len(half1) + len(half2))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 join.py
RAIJIN{malgentatexturemofsj7hk44wtsh762nv46lt3bnprcmttbaqxknux66rnaddmyd}
length of the inner flag: 65
```

## Flag

```
RAIJIN{malgentatexturemofsj7hk44wtsh762nv46lt3bnprcmttbaqxknux66rnaddmyd}
```

## Lessons Learned

- An identifier that looks like a hash is still an identifier. Treating `F5C4612C8848B517DBE7FFE64D7D30` as a name to be searched on three platforms was the unlock for this challenge.

- Profile metadata is data. The account had no posts, so the bio was the entire payload, and skipping it would have ended the chain.

- Two lookup systems can hand you the same string. The keyserver user ID and the profile display name were both `irCgPekP6sg`, and that agreement is what confirmed the hop.

- Unlisted is not hidden. Any video ID resolves, so a video ID found in a keyring is enough to reach a video no search would return.

- Half flags must be rejoined in order. The first half came first in the chain, and the two halves together were 65 characters of inner flag.

## References

- `yt-dlp` for reading channel listings and video descriptions without the browser

- Mastodon REST API, `GET /api/v1/accounts/<id>` for the profile note and display name

- The `keyserver.ubuntu.com` SKS lookup endpoint, `op=index&search=0x<key id>`

- Pastebin raw endpoints, `https://pastebin.com/raw/<slug>`

- YouTube unlisted video behaviour, `https://www.youtube.com/watch?v=<id>`

---
