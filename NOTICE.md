# Notices

## This project

Licensed under the **PolyForm Noncommercial License 1.0.0** (see [LICENSE.md](LICENSE.md),
<https://polyformproject.org/licenses/noncommercial/1.0.0>). SPDX identifier: `PolyForm-Noncommercial-1.0.0`.

In plain words (this summary is not the license; the license text decides):

- **Allowed for anyone, free:** personal use, research, testing, study, hobby projects; use by charities,
  schools and universities, public research organisations, public safety/health organisations and government
  institutions; modifying it and sharing it (including modified versions) under the same terms.
- **Not allowed:** any commercial purpose: using it in or for a business, selling it, offering it as a paid
  product or service, or integrating it into a commercial offering. A commercial licence can only be granted
  separately by the licensor.
- Anyone who redistributes it must pass on the license terms (or URL) and the `Required Notice:` line.
- No warranty and no liability.

This is a *source-available* licence, not an OSI-approved "open source" licence (open-source licences cannot
forbid commercial use). GitHub will show it as "Other".

## Third-party material NOT covered by this licence

| Material | Where | Owner / terms |
|---|---|---|
| The artex-killa technique (a fake "Blocked by hook" notice, a `/.well-known/intent` catcher, a stop notice that triggers `kill_work`) | whole project | Idea by Thinkst Applied Research, [thinkst/artex-killa](https://github.com/thinkst/artex-killa), credited. **No Thinkst text or code is included:** the lure wording in `lures.py` is this project's own, and the CI guard `ci/check_no_thinkst_text.py` fails on any run of 8+ words from Thinkst's texts. |
| Thinkst's `PAGE` and `STOP` texts | **not in this repository**; fetched by each user into their own lure folder with `tools/fetch_thinkst_lures.py` or by hand | © Thinkst Applied Research. Their repository publishes **no licence** (checked 2026-12-21), so the texts remain all rights reserved. Use them in your own installation; do not commit them (the lure folders are git-ignored) or redistribute them. |
| Behaviour modelled on ARTEX | – | [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX); no ARTEX code is included. |
| T-Pot integration | `tpot/` | [telekom-security/tpotce](https://github.com/telekom-security/tpotce) (GPL-3.0); no T-Pot code is included. The scripts edit the user's own T-Pot files at install time. |
