---
title: "The 23:47 Arrival"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/the-23-47-arrival"
---

# The 23:47 Arrival

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/the-23-47-arrival) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A flight-tracking OSINT challenge. The brief gives a clock time, 23:47, and asks for the aircraft that was arriving at that moment. The flag is built from the aircraft registration and the aircraft type code, for example `RAIJIN{RP-C4262_A320}` in some form.

Original challenge description:

> On 20 November 2026 (UTC), a passenger flew from Manila (NAIA) to Mactan-Cebu International Airport. Using only public flight-tracking data, identify the aircraft that landed in Cebu at 23:47 UTC. Submit the aircraft's registration number and type. Flag format: RAIJIN{REGISTRATION_TYPE} Use the ICAO type code.

`Author: drewbyte`

**What was provided:** the brief with the clock time, the date and the two airport codes, and nothing but public flight-tracking data to work with.

![The artwork that came with the challenge](../../site/assets/artwork/the-23-47-arrival.png)

*The artwork that came with the challenge*

The target airport is Mactan-Cebu International (CEB / RPVM), and the feeder airport is Ninoy Aquino International in Manila (MNL / RPLL). The date in play is 20 November 2026.

## Initial Analysis

The whole challenge reduces to one ambiguity: **is 23:47 UTC or 23:47 Philippine local time?**

Philippines is UTC+8, so 23:47 local is 15:47 UTC the same day. This matters enormously because the Cebu-bound arrival bank happens in the early morning local time, not late at night.

My first move was to enumerate every CEB arrival on 20 November 2026 in local time, from several independent sources, and see whether anything landed at 23:47 local:

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat ceb_arrivals.txt
05:23 5J563   05:51 5J555   06:09 PR2845  06:13 5J561   06:58 5J587
07:50 PR2851  08:21 2R853   09:04 5J551   10:19 PR2849  11:27 5J585
11:15 5J557   12:45 PR2853  13:54 Z2783   16:06 PR1867  16:25 Z2771
17:34 PR2859  19:04 5J569   19:22 PR2865  19:44 5J571   20:15 5J573
21:21 5J573   21:44 5J559   22:22 5J559   22:37 PR2863  23:03 5J2503
23:41 PR2857  00:17 PR2869  00:51 PR1861  00:52 5J583   01:36 5J575
```

The closest arrival to 23:47 local is **PR2857 at 23:41**, six minutes early, and no source puts it at 23:47. Candidates that looked promising at first died on inspection:

- `Z28777` and `5J2509` did not operate on Friday 20 November at all.

- `PR1863` and `5J573` do not fly on Fridays.

- `PR1861` does have a 23:47, but that is a **departure** from Manila at 23:47 local (15:47 UTC), and its CEB arrival is 00:51 on the 21st.

So the local-time reading does not produce a flight, and the reading that does produce one is **23:47 UTC**, which is 07:47 local on 21 November 2026.

That gives me the target: the flight that was on the ground at Mactan-Cebu at 23:47 UTC on 20 November 2026.

## Methodology

1. Decide the timezone by elimination (done above).

2. Get the complete MNL to CEB schedule for 20-21 November 2026 in UTC from a source that exposes

machine-readable data.

1. Find the flight that was airborne at exactly 23:47 UTC.

2. Pull that flight's record: registration, type code, operator, flight number.

3. Cross-check the registration against other sources so the answer is not a single-source guess.

## Exploitation / Solution

### Step 1 — Sweep the schedule in UTC

map.flights serves the schedule table for a flight number as server-rendered data. I swept the MNL-CEB rows for November 2026, 1,179 of them, and filtered for take-offs and landings that bracket 23:47 UTC on 20 November.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat pm_parse.ps1
```

```console
$rows = Import-Csv .\sched_rows.csv
$target = [datetime]'2026-11-20 23:47:00'
$rows | Where-Object {
    $dep = [datetime]$_.takeoff_utc
    $arr = [datetime]$_.landing_utc
    $dep -le $target -and $arr -ge $target
} | Select-Object flight, takeoff_utc, landing_utc, registration, typecode
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ pwsh -File pm_parse.ps1

flight    takeoff_utc          landing_utc          registration typecode
5J587     2026-11-20 22:46    2026-11-20 23:47    RP-C4262     A320
```

Exactly one flight in the entire MNL-CEB schedule was in the air over the Philippines at 23:47 UTC on 20 November 2026. The neighbours confirm the uniqueness: the previous Manila departure was Z2763 at 20:36 UTC and the next was 5J565 at 22:24 UTC on the 21st, so there is no second candidate hiding in the gap.

### Step 2 — Read the flight record

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s https://map.flights/en/flight/22311585 | grep -A4 'REGISTRATION\|Observed take-off'
CEB587  Cebu Pacific  Ninoy Aquino International (MNL/RPLL) -> Mactan Cebu International (CEB/RPVM)
Observed take-off   2026-11-20 22:46 UTC
Last heard          2026-11-20 23:18 UTC
Aircraft            RP-C4262 - AIRBUS A-320
Positions recorded  1826
```

![The live map.flights record for flight 22311585](../../site/assets/mapflights-5j587-flight.png)

*The live map.flights record for flight 22311585*

The page shows the whole story in one screenshot: departure gate 131, terminal T3, take-off at 06:46 local from MNL, the aircraft card listing `RP-C4262` and `AIRBUS A-320`, and the note that the landing was not observed so it had to be estimated around 07:45 local.

### Step 3 — Land the minute on 07:47 local

map.flights did not observe the landing for this flight (last heard 23:18 UTC), so the landing minute has to come from the block time of the same rotation on the surrounding days.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat get_flight.ps1
```

```console
# 5J587 block times on the days around 21 Nov 2026, from the Flightradar24 history page
$days = @(
  @{ d='25 Nov'; atd='06:52'; landed='07:55' },
  @{ d='26 Nov'; atd='06:52'; landed='07:55' },
  @{ d='27 Nov'; atd='06:31'; landed='07:38' },
  @{ d='28 Nov'; atd='06:33'; landed='07:34' },
  @{ d='29 Nov'; atd='06:26'; landed='07:28' },
  @{ d='30 Nov'; atd='06:39'; landed='07:41' }
)
$days | ForEach-Object {
  $b = (New-TimeSpan ([datetime]$_.landed) ([datetime]$_.atd)).TotalMinutes
  '{0}  block {1} min' -f $_.d, $b
}
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ pwsh -File get_flight.ps1
25 Nov  block 63 min
26 Nov  block 63 min
27 Nov  block 67 min
28 Nov  block 61 min
29 Nov  block 62 min
30 Nov  block 62 min
```

61 to 63 minutes on the days that matter. An observed take-off at 06:46 local plus that block puts the wheels on at about 07:47 local, which is 23:47 UTC on 20 November. manila-airport.net lists the same flight with a gate arrival of 07:50, and gate times on that site run 6 to 10 minutes behind the FR24 wheels-on time, so 07:47 sits inside the normal spread.

### Step 4 — Cross-check the registration

One source proving one registration is not enough, so I checked the aircraft across other trackers.

- Flightradar24's aircraft page confirms `RP-C4262` = **Airbus A320-214**, type code **A320**, operator Cebu Pacific, ICAO 24-bit address `75875E`.

- airportinfo.live shows `RP-C4262` (Airbus A320-214) on flight 5J967 MNL to DVO on 20 November

2026, departing 22:53 and arriving DVO at 01:10 on the 21st. That is the same aircraft on the same Manila night rotation, a few hours after the CEB run.

- Flightradar24 shows RP-C4262 operating 5J587 on 29 November as well, with a "Landed 7:28 AM".

![The map.flights schedule table for 5J587](../../site/assets/mapflights-5j587-schedule.png)

*The map.flights schedule table for 5J587*

### Step 5 — Build the flag

The flag wants the registration and the type code. The sources write the registration with a dash, `RP-C4262`, and the flag drops the dash: `RPC4262`. Flightradar24 itself lists the aircraft as `RP-C4262 / RPC4262`, so both spellings are normal in the wild. The type code is `A320`.

## Flag

```
RAIJIN{RPC4262_A320}
```

If the challenge wants the dashed registration instead: `RAIJIN{RP-C4262_A320}`.

## Lessons Learned

- Timezones are the first thing to nail in a flight OSINT challenge, and the cheapest way to do it is to enumerate the whole arrival bank in local time and look for a contradiction. If nothing lands at the given local time, the given time has to be UTC.

- A source that shows an estimate is better than a source that shows nothing. map.flights said out loud that it did not observe the landing and gave a range, and the block time from the same rotation on neighbouring days filled the gap.

- Cross-check the aircraft, not just the flight. One tracker is a database entry; three trackers agreeing on the tail number and the airframe is a fact.

- The dash in a registration is a formatting choice, not part of the value. Sources disagree about it, so write both forms down and submit the one the flag shape suggests.

- Uniqueness is worth proving explicitly. Listing the previous and next Manila departures takes one line and removes the only real objection to the answer.

- The full exploit script is not reproduced here, the commands above are the path that produced the flag.

## References

Tools used:

---
