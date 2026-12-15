# How Claude writes posts for a client

Claude drafts; a person adds the image, approves and schedules. Claude never schedules or sends anything.

## Workflow (one client at a time)
1. **Fill the client profile** (`clients/<slug>/profile.json`) from connected tools (SEO/business-profile data, the client's website, Vendasta listings). Mark anything uncertain for a human to check. Do not guess facts: hours, prices, offers, staff names, awards and years in business come only from a source.
2. **Draft posts** as `clients/<slug>/posts/<name>.json` with only these fields: `text`, `channels`, `media_urls`. Leave `media_urls` empty. A person adds the image. Pick channel IDs only from the account's real channel list.
3. **Open the page** (`./run-ui.sh`), review each post, add the image, then preview, draft and schedule. Scheduling still needs a typed confirmation and the approver's name.

## Rules for every post
- Open with the point, in the first line (most feeds cut text after about two lines).
- One idea per post. One clear next step (call, book, visit, learn more).
- Plain words in the client's tone from the profile. No filler, no invented urgency, no stock phrases.
- Facts only from the profile or a named source. Never claim results, rankings, "best" or "guaranteed" unless the client can prove it.
- Follow the profile's `avoid` list and `compliance_notes` (health, legal and lending businesses have strict claim rules). When unsure, leave the claim out and flag it.
- Never include client personal data, patient or customer details, or real testimonials without written permission.
- Check spelling, links and phone numbers against the profile.

## Hashtags (honest version)
Hashtags help people find a post by topic. They do not guarantee reach, and no one can promise a post will perform. What works in practice:
- Few and specific: about 1-3 on Facebook, 3-5 on LinkedIn, 3-5 on Instagram.
- Mix one brand tag, one local tag and one or two topic tags. Local and topic tags beat generic ones such as #love or #instagood.
- Put them at the end, in `CamelCase` so screen readers read them properly.
- Use the profile's `hashtags_always`; never use `hashtags_never`.
- Do not use banned, misleading or unrelated tags to chase reach.

## Per-platform notes
- **Facebook:** conversational, 1-3 short paragraphs, question or clear call to action.
- **Instagram:** needs an image. First line carries the hook; tags at the end.
- **LinkedIn:** professional, useful, a little longer; avoid hard sell.
- **Google Business Profile:** local and specific; include the offer or event and a way to act.

## Variety
For a batch, vary the type: helpful tip, behind the scenes, service spotlight, local event or season, reminder, question. Do not repeat the same opening twice in a batch.
