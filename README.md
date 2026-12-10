<p align="center">
  <img src="docs/raijin-ctf-logo.png" alt="RAIJIN CTF 2026" width="220">
</p>

<h1 align="center">RAIJIN CTF 2026 Write-ups</h1>

<p align="center">
  Forty-five write-ups from the sixty-one challenges solved at
  <a href="https://raijin-ctf-2026.online/">RAIJIN CTF 2026</a>, by
  <b>Zeraxis</b>, player <code>zshrc</code>. The event ran more than that,
  and forty-five of the sixty-one are written up here.
</p>

<p align="center">
  <a href="https://raijin-ctf-2026-writeups.pages.dev/"><b>Read the site</b></a>
  &nbsp;·&nbsp;
  <a href="#the-catalogue">Browse the write-ups</a>
  &nbsp;·&nbsp;
  <a href="https://zhameer.tampugao.workers.dev/writeups">Part of the collection</a>
</p>

---

<p align="center">
  <img src="docs/scoreboard.png" alt="The Zeraxis team page on the RAIJIN CTF 2026 scoreboard: 18th place, 11000 points." width="820">
</p>

| | |
| --- | --- |
| Write-ups | **45** of the **61** challenges solved |
| Points | **11000** |
| Rank | **18th** |
| Team | Zeraxis, one player, `zshrc` |

## The catalogue

Every challenge is written up: the background, the analysis, the commands, the flag and what went wrong on the way. They are grouped by category, and the same pages are published as a site.

#### Adversarial Machine Learning (1)

- [Second-Order Shadows](<writeups/Adversarial Machine Learning/second-order-shadows.md>) · 200 points

#### Cloud (1)

- [Mga Tala Ni San Isidro](writeups/Cloud/mga-tala-ni-san-isidro.md) · 100 points

#### Crypto (3)

- [Oracle Cascade](writeups/Crypto/oracle-cascade.md) · 100 points
- [Raijin's Drumbeat](writeups/Crypto/raijins-drumbeat.md) · 100 points
- [Sealed by Thunder](writeups/Crypto/sealed-by-thunder.md) · 300 points

#### Forensics (11)

- [2nd Shift](writeups/Forensics/2nd-shift.md) · 100 points
- [Afterimage](writeups/Forensics/afterimage.md) · 100 points
- [audit](writeups/Forensics/audit.md) · 100 points
- [Black Camellia](writeups/Forensics/black-camellia.md) · 200 points
- [Blind Carbon](writeups/Forensics/blind-carbon.md) · 100 points
- [Clouded Metrics](writeups/Forensics/clouded-metrics.md) · 200 points
- [Cold Restart](writeups/Forensics/cold-restart.md) · 250 points
- [Dead Reckoning](writeups/Forensics/dead-reckoning.md) · 100 points
- [Kageokuri - The Call from 31 November](writeups/Forensics/kageokuri.md) · 300 points
- [Last Impression](writeups/Forensics/last-impression.md) · 100 points
- [Sidestone](writeups/Forensics/sidestone.md) · 100 points

#### Hardware (2)

- [Silicon Oracle](writeups/Hardware/silicon-oracle.md) · 300 points
- [Storm Gate](writeups/Hardware/storm-gate.md) · 250 points

#### Misc (6)

- [Are You Human?](writeups/Misc/are-you-human.md) · 100 points
- [Dead Drop](writeups/Misc/dead-drop.md) · 100 points
- [Elektronikong Liham](writeups/Misc/elektronikong-liham.md) · 200 points
- [Kamon Machine](writeups/Misc/kamon-machine.md) · 100 points
- [Paper Trail](writeups/Misc/paper-trail.md) · 100 points
- [The Chords](writeups/Misc/the-chords.md) · 100 points

#### Mobile (1)

- [Lantern](writeups/Mobile/lantern.md) · 300 points

#### Osint (8)

- [25+ Points](writeups/Osint/25-plus-points.md) · 100 points
- [Can you found me?](writeups/Osint/can-you-found-me.md) · 150 points
- [Gutom Mode!](writeups/Osint/gutom-mode.md) · 100 points
- [Just Follow Hansel](writeups/Osint/just-follow-hansel.md) · 100 points
- [The 23:47 Arrival](writeups/Osint/the-23-47-arrival.md) · 100 points
- [The Blue Seam](writeups/Osint/the-blue-seam.md) · 100 points
- [The Usual Place](writeups/Osint/the-usual-place.md) · 300 points
- [What the Mall](writeups/Osint/what-the-mall.md) · 100 points

#### Pwn (5)

- [Broken Frames](writeups/Pwn/broken-frames.md) · 200 points
- [Header Boundary](writeups/Pwn/header-boundary.md) · 250 points
- [Jeepney Dispatch](writeups/Pwn/jeepney-dispatch.md) · 100 points
- [Pandora](writeups/Pwn/pandora.md) · 500 points
- [Phantom Relay](writeups/Pwn/phantom-relay.md) · 300 points

#### Rev (2)

- [Last Revision](writeups/Rev/last-revision.md) · 100 points
- [The Glass Aria](writeups/Rev/the-glass-aria.md) · 100 points

#### Web (5)

- [Aegis Cloud](writeups/Web/aegis-cloud.md) · 300 points
- [Raijin Gov](writeups/Web/raijin-gov.md) · 500 points
- [Stormcaller](writeups/Web/stormcaller.md) · 500 points
- [Trustbound](writeups/Web/trustbound.md) · 250 points
- [VillageConnect](writeups/Web/village-connect.md) · 150 points

<!-- 45 write-ups in 11 categories -->

## Layout

| Path | What it is |
| --- | --- |
| `writeups/` | The write-ups as markdown, one folder per category |
| `site/` | The published site, hand written HTML and CSS |
| `tools/html_to_md.py` | Turns the site pages into the markdown under `writeups/` |
| `tools/gen_index.py` | Rebuilds the catalogue in this README and in `docs/` |
| `tools/check_copy.py` | Checks that the copy has not drifted back into boasting |
| `tools/prep_docs.py` | Prepares the pictures in `docs/` from the scoreboard screenshot |
| `docs/` | The pictures in this README |

The site holds the words and the markdown is generated from it. Edit the site, run the generator, commit both.

## Running it locally

The site is hand written HTML and CSS. There is no build step and no dependency to install.

```
npx serve site
```

## Regenerating the markdown

```
python tools/html_to_md.py
```

It reads `site/writeups/*.html` and writes `writeups/<Category>/<slug>.md`, with the image paths rewritten to point at `site/assets/`. The catalogue in this README is rebuilt by `python tools/gen_index.py`, and `python tools/check_copy.py` fails if the site copy drifts back into boasting.

## Deploying

Cloudflare Pages is connected to this repository, so every push to `main` is built and published. The build has no command and the output directory is `site`, which means the files in `site/` are what the site serves.

The live site is <https://raijin-ctf-2026-writeups.pages.dev>.

## Credit

The challenges are the work of the RAIJIN CTF 2026 authors: kuroshiro, drewbyte, ruur, caramellia and zoroark. The artwork on the site is Ogata Korin's Wind God and Thunder God, Katsushika Hokusai's Raijin, and the gold Raijin statue over the temple gate at Myofuku-ji in Kyoto.
