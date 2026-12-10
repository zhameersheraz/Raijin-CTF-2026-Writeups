# Raijin CTF 2026 Write-ups

Forty-five write-ups from the sixty-one challenges I solved solo at Raijin CTF 2026, published as a static site.

- Live site: https://raijin-ctf-2026-writeups.pages.dev/
- The event: https://raijin-ctf-2026.online/
- Player `zshrc`, team Zeraxis. 61 solves, 11000 points, rank 18.

The write-ups cover Pwn, Forensics, Web, OSINT, Rev, Crypto, Hardware, Misc, Mobile, Cloud and Adversarial Machine Learning. Every challenge in the index was worked solo, from the first request to the last byte of the flag.

## Layout

| Path | What it is |
| --- | --- |
| `index.html` | The catalogue, the searchable write-up index and the credits |
| `writeups/` | One page per challenge, 45 of them |
| `theme.css` | The whole stylesheet |
| `assets/art/` | The artwork and the screenshots the write-ups use |
| `404.html` | The not found page |

The site is hand written HTML and CSS. There is no build step and there is no dependency to install.

## Running it locally

Any static server will do.

```
npx serve .
```

or

```
python -m http.server 8000
```

## Deploying

Cloudflare Pages, static, no build command, output directory `.`.

```
npx wrangler pages deploy . --project-name raijin-ctf-2026-writeups --branch main
```

## Credit

The challenges are the work of the Raijin CTF 2026 authors: kuroshiro, drewbyte, ruur, caramellia and zoroark. The artwork is Ogata Korin's Wind God and Thunder God, Katsushika Hokusai's Raijin, and the gold Raijin statue over the temple gate at Myofuku-ji in Kyoto.
