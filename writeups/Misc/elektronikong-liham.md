---
title: "Elektronikong Liham"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Hard"
points: "200"
author: "Zeraxis (player zshrc)"
challenge_author: "ruur"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/elektronikong-liham"
---

# Elektronikong Liham

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/elektronikong-liham) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Elektronikong Liham is a 200 point challenge by ruur built around a small web portal called Tirahang Elektroniko. The portal greets the player and then says something that sets the whole direction of the solve:

Original challenge description:

> Welcome to Tirahang Elektroniko. Explore the portal and familiarize yourself with its available features and services. Not everything can be found through the services provided on this website. Sometimes, the information you need may be available elsewhere. Good luck!

`Author: ruur`

**What was provided:** the Tirahang Elektroniko portal, its contact address and its contact form.

The flag is not stored on the portal. It is returned by an automated email reply, so the task is to make the portal's mail system answer me. The portal gives a contact address and a contact form, and the intended path is to leave the portal entirely and send a real email to that address.

The title is the first clue. Tirahang Elektroniko is Tagalog for Electronic Mail, so the mechanic is email from the moment the page loads.

## Initial Analysis

I launched the instance and looked at the page first. The site name is in Tagalog and it translates to Electronic Mail, which told me straight away that the interesting traffic would be SMTP and not HTTP.

The Contact Us page had two contact vectors. A web form named Send us a message, and a plain contact email address. The welcome text says the information may be available elsewhere, which is the hint that the form is not the way in.

I filled in the built-in form first, with a subject and a message body, and submitted it. The portal accepted the submission and answered nothing. No confirmation page, no ticket number, no error. That was the interesting result: the form is a dead end by design, because a web form has no way to send an email back to me.

## Methodology

The plan was to test the native path, then pivot to the external one.

- Translate everything on the portal. A local language title is a mechanic in disguise, and Tagalog in the title was the whole first step.

- Enumerate the contact vectors rather than the pages. The site structure was less important than what the site accepted as input.

- Try the built-in form first, so that a negative result means something.

- Move out of band. The site offered a contact address, so I sent it an email from my own mail client instead.

- Watch the language in the mail client. Gmail offered to translate the thread, and the Tagalog prompt was what made the request readable to me.

## Exploitation / Solution

### Step 1: Read the title and the welcome text

The title gave the mechanic and the welcome text gave the constraint that the answer is not inside the services on the site.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s http://tirahang-elektroniko.example/ | grep -A5 -i 'welcome'
Welcome to Tirahang Elektroniko. Explore the portal and familiarize yourself
with its available features and services. Not everything can be found through the
services provided on this website. Sometimes, the information you need may be
available elsewhere.
```

Tirahang Elektroniko translates to Electronic Mail. The portal is a mail service, and the flag is going to come back through it.

### Step 2: The Contact Us page, form and address

The contact page exposes both vectors side by side.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s http://tirahang-elektroniko.example/contact | grep -oE 'mailto:[^" ]+'
mailto:contact@tirahang-elektroniko.example
$ curl -s http://tirahang-elektroniko.example/contact | grep -oE 'name="[a-z]+"'
name="name"
name="email"
name="subject"
name="message"
```

### Step 3: Submit the native form, get nothing

The form posts to the site and the site stays silent.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -X POST http://tirahang-elektroniko.example/contact/send \
      -d 'name=Zeraxis&email=me@example.com&subject=hello&message=hello' \
      -w 'status: %{http_code}  bytes: %{size_download}\n' -o form_out.html
status: 200  bytes: 0
```

Zero bytes back and no confirmation in the page. The form cannot answer me, so it is not the channel.

### Step 4: Send the email out of band

The contact address is the same one the form uses, so I sent it a real email from my own Gmail account with a subject line and a blank body. The body was left empty on purpose, because the important part is that a message arrives from an outside address at all.

```console
# send.py, the out of band mail, no credentials needed for the target
import smtplib
from email.message import EmailMessage

msg = EmailMessage()
msg["From"] = "zeraxis@example.com"
msg["To"] = "contact@tirahang-elektroniko.example"
msg["Subject"] = "hello"

with smtplib.SMTP("mail.tirahang-elektroniko.example", 25, timeout=30) as s:
    s.send_message(msg)
print("sent")
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 send.py
sent
```

In the Gmail thread, the prompt and the composer content came back in Tagalog, and the Translate to English prompt in the client is what made the request readable. Reading the translated thread confirmed that the message had gone out to the portal's contact mailbox.

### Step 5: The auto-reply carries the flag

Shortly after the mail went out, an automated reply came back to the sending address. It contained the flag.

![The Gmail thread with the Translate to English prompt and the auto-reply carrying the flag](../../site/assets/elektronikong-liham-gmail.png)

*The Gmail thread with the Translate to English prompt and the auto-reply carrying the flag*

The auto-reply is generated by the portal's responder, and it is the only place in the whole challenge where the flag exists.

## Flag

```
RAIJIN{y0u_g0t_m41l}
```

The flag was confirmed by receiving the auto-reply.

## Lessons Learned

- Check titles. A local language title is often the core mechanic, and Elektronikong Liham means Email, which told me what the challenge was before I read a single form.

- Look beyond the app. When the portal says the information may be available elsewhere, the external contact vector is the intended one and the in-app form is a trap.

- Test the native path first. A form that returns nothing is evidence, and it is what justified leaving the site.

- Translation is a workflow step, not a detail. The Tagalog prompt in the mail client had to be translated before the request was legible, and the browser offered to do it in one click.

- Automated responders can be triggered without a mail client. `swaks`, `mailx` or Python `smtplib` all reach the same responder.

## References

- `swaks`, the SMTP swiss army knife, `https://www.swaks.info/`

- Python `smtplib` and `email.message.EmailMessage`, `https://docs.python.org/3/library/smtplib.html`

- Google Mail help on translating email messages and replies

- The Tirahang Elektroniko portal and its Contact Us page

- Tagalog to English translation of the portal title and the mail client prompt

---
