# 🎅 Secret Santa — nobody knows who drew whom

A small website for a friend group's Secret Santa. Friends join with their name, the organizer starts the draw,
and each person sees only their own match. Then giver and receiver can chat anonymously.
**Nobody can read the full list of pairings, not even the organizer or the database owner.** The only exception
is an optional verifier, who can open a sealed copy with their own password.

Pages (UI in Italian):

| Page | Who | What |
|---|---|---|
| `index.html` | everyone | join, reveal your match, the two anonymous chats, secret recovery link |
| `admin.html` | you | info/budget text, close sign-ups, exclusions, draw, undo draw |
| `verifica.html` | the third person | register a password before the draw, open and check the sealed log after |

---

## Setup (about 15 minutes)

### 1. Supabase (free)
1. Create an account at <https://supabase.com>, then **New project** (any name; pick an EU region).
2. Open **SQL Editor → New query**, paste all of [`supabase/setup.sql`](supabase/setup.sql) and click **Run**.
   It should end with "Success. No rows returned".
3. Open **Project Settings → API** (or **API Keys**) and copy:
   - the **Project URL** (`https://xxxx.supabase.co`)
   - the **anon / publishable** key (**not** the `service_role`/secret key!)
4. Paste both into [`js/config.js`](js/config.js).

> Free Supabase projects pause after about a week with no activity. If the page stops loading, open the Supabase
> dashboard and click **Restore**. Your data is kept.

### 2. GitHub Pages
1. Create a new GitHub repository (it can be public: it contains no secrets) and push this folder.
   ```bash
   git init && git add . && git commit -m "Secret Santa"
   git branch -M main
   git remote add origin https://github.com/<you>/secretsanta.git
   git push -u origin main
   ```
2. On GitHub: **Settings → Pages → Build and deployment → Deploy from a branch → `main` / `(root)` → Save**.
3. After about a minute the site is at `https://<you>.github.io/secretsanta/`.

### 3. Claim the admin page right away
Open `https://<you>.github.io/secretsanta/admin.html` **before sharing anything**. The first password typed there
becomes the admin password (min. 8 characters).

---

## Running the Secret Santa

1. **Admin page:** set the title and the info text (budget, date, place).
2. Send `verifica.html` to your **verifier**. They choose a password (only they know it) and **write down the code**
   it shows, for example `9A45-AD35-E7A6-2B7B`. This must happen **before the draw**.
3. Send the main link to the group. **Join yourself too** from the main page. Everyone gets a 🔑 secret link:
   tell them to save it (it's their way back in on another phone or browser).
4. When everyone is in, go to **Admin → Chiudi iscrizioni**, optionally add **exclusions** (e.g. couples),
   then **🎲 Fai l'estrazione**.
5. Send the group: *"Estrazione fatta! Aprite il link e scoprite a chi fate il regalo 🎁"*.
6. Each person opens the link, taps **Apri la busta** and sees their match. Below are two chats:
   - **Scrivi a X:** you write to your receiver; they only see "Babbo Natale segreto".
   - **Il tuo Babbo Natale segreto:** you write to whoever drew you.
7. The verifier opens `verifica.html`, checks that the code matches the one they wrote down, enters the password,
   and sees ✅ or a list of problems. The pairings stay hidden unless they click "Mostra".

---

## How the secrecy works

- When someone joins, **their browser creates a private key** that never leaves their device (except inside their
  own secret link). Only the matching public key is uploaded.
- The draw runs **in the admin's browser**. Each match is encrypted for its giver's public key, and the clear-text
  result is never shown, stored or sent. The database only receives locked envelopes.
- Each giver and receiver pair gets a random **chat channel** and key inside their envelopes. Messages are encrypted
  in the browser. The database stores only ciphertext under a hash of the channel id, with no sender identity.
- The **verifier's** private key is stored encrypted with their password. The full log is sealed for that key, so only
  the verifier can open it.
- **Anonymous public check:** after revealing, each browser confirms its channels (as giver and as receiver) and
  reports whether it drew itself, without saying who it is. "4/4 complete, 0 problems" means the draw is a valid
  permutation, without anyone learning it.
- Database tables can't be read directly through the API. Every access goes through checked functions.

### Honest limits
- The organizer has to run the page as published. Someone who edits the JavaScript to print the result before
  encrypting it could cheat. The verifier and the public check can catch broken or rigged draws, but can't catch
  someone who **peeks**.
- The database owner can see *when* rows are written. By correlating timing ("Marco said he opened it at 20:03"),
  a determined snoop could guess some links. Fine among friends, not bank-grade.
- With **many exclusions in a small group**, the organizer may be able to work out some pairings logically.
- If someone loses their device **and** their secret link, their envelope can't be opened. You'd have to undo
  and redo the draw (everyone sees "estrazione n° 2", and all chats are erased).
- Notifications only fire while the page is open (or in a background tab). They are not real push messages, so a
  group message ("draw done!") is still the reliable signal.
