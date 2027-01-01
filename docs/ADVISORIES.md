# Advisories (shield)

Every 6 hours host-guard lists what runs on the server and checks it against official,
machine-readable vulnerability sources. It mails what matters by tier, and it can fix Critical
findings by itself after a hold the admins can stop. It runs plain rules over published data:
no AI model or agent decides anything.

```bash
sudo hostguard shield                 # a run now (the timer runs it every 6 hours)
sudo hostguard inventory              # what runs here, and what is not covered
sudo hostguard findings               # open findings with their IDs
sudo hostguard hold ID                # stop the automatic fix of one finding
sudo hostguard fix ID                 # fix it now (restore point first)
sudo hostguard ignore ID "reason"     # does not apply here
sudo hostguard undo RESTORE_POINT     # put a fix back
sudo hostguard sources                # the sources, when each was last read
sudo hostguard sources add NAME https://URL [feed|page]
sudo hostguard sources remove ID
```

## What is checked

| Part | Where from |
|---|---|
| OS packages, and which ones running programs load | dpkg, apk or rpm, plus `/proc/*/maps` |
| Containers and their packages | every running container, read inside it |
| Upstream server programs (nginx, PHP, Java, Node.js, OpenSSL, OpenSSH, Redis, PostgreSQL, MariaDB, Python, sudo, runc, Docker) | their own version output, on the host and in containers |
| Python packages and Java archives on disk | the files themselves |

`hostguard inventory` lists what is **not covered** as well, so nothing is skipped without
anyone knowing.

## Sources

**Official sources decide:**
- CISA Known Exploited Vulnerabilities;
- OSV (distributions, PyPI, npm, Maven, GitHub advisories);
- NIST NVD;
- FIRST EPSS;
- endoflife.date;
- vendor advisory pages such as nginx.org.

**A CVE from NVD must be about the product, not just mention it** (0.9.1). NVD's keyword
search returns every recent CVE whose text names the product anywhere, such as a router
firmware that ships nginx. A CVE counts for a product only when one of its vulnerable CPEs
names that product (vendor or product name). While NVD has not analysed it yet (no CPEs),
the description's subject, the words before "contains", "allows" and the like, must name the
product. A fix version named in the description counts only for the same version line
(major.minor, else major): a firmware's 5.3.7 is never read as a fix for nginx 1.30.7.

**A vendor's own package is checked as the vendor's product** (0.9.2). Images such as the official
nginx image install the vendor's Debian package (`1.30.9-1~trixie`, from nginx.org), not Debian's.
Such a package (same place, same version as an upstream product that is not a distribution build)
is checked as that product (the vendor's page, NVD, endoflife.date), never against the
distribution's security data, which describes the distribution's own package of another version.
`ci/advisory_accuracy.py` checks the scanner weekly against releases whose answer is known.

**Cloud and vendor bulletins** are official too, and read on every run wherever host-guard
runs (see [below](#cloud-and-vendor-bulletins)): Oracle's Critical Patch Updates, Security Patch
Updates and Security Alerts; AWS security bulletins; Google Cloud security bulletins; the
Microsoft Security Update Guide (MSRC, which covers Azure); and the distribution's own notices
(Ubuntu USN, Debian DSA, Amazon Linux ALAS, AlmaLinux, Arch Linux, each read only on that
distribution). On a VPS, the provider's own status page (Contabo, Hostinger, Hetzner,
DigitalOcean, Linode, Scaleway, UpCloud, OVHcloud) is read too, only on that provider.

**Context sources never start anything.** Research labs, the oss-security list, security
news, and any source the admins add are read for what they say about software on this server.
The mails show it next to the findings.

### Adding a source

Admins can add the sources they trust from the dashboard (**Advisory sources**) or with
`hostguard sources add`. An added source:

- must be an `https` address on a public host. It is checked when added, again before each
  read, and on the connection actually made, through every redirect. This keeps it away from
  the server itself, its network and the cloud metadata service;
- is always context, never official;
- is mailed to every admin when added or removed;
- counts toward the limit of `SOURCES_MAX` (20). From the dashboard, at most 10 changes an
  hour, each confirmed with a fresh code mailed to the admin.

### Reading web pages through a reader

A **web page** source (`page`) is read as text. With `READER` set, for example to the Jina
Reader at `https://r.jina.ai/`, pages come back as clean Markdown. The reader's own key, if
it has one, goes in `.env` as `READER_KEY`. Without a reader, the page is read directly and its
tags are stripped. Official sources never go through the reader.

## Cloud and vendor bulletins

```bash
sudo hostguard bulletins              # the bulletins that concerned this server, newest last
```

Every shield run reads the bulletins below and compares each new one with the inventory.

| Source | Cloud | What is read |
|---|---|---|
| Oracle Critical Patch Updates, Security Patch Updates, Security Alerts | Oracle Cloud | the feed, then each new advisory's risk matrices (CVE, product family, CVSS, affected versions) |
| AWS security bulletins | AWS | the feed: title and text |
| Google Cloud security bulletins | Google Cloud | the feed: title and text |
| Microsoft Security Update Guide (MSRC) | Azure | the feed: title and text |
| Ubuntu USN, Debian DSA, Amazon Linux ALAS | the distribution | the packages each notice names |
| AlmaLinux announcements, Arch Linux Security Advisories | the distribution | title and text |
| Contabo, Hostinger, Hetzner, DigitalOcean, Linode, Scaleway, UpCloud, OVHcloud status | that VPS provider only | each item; one about security, the hosts, the hypervisor, reboots or maintenance is mailed as about this platform |

The provider comes from the cloud metadata service on AWS, Google Cloud, Azure and Oracle
Cloud; on a VPS, from the firmware strings (DMI) or the reverse name of the server's public
address (`*.contaboserver.net`, `*.hstgr.cloud`, ...), or `CLOUD=contabo` in `guard.conf`.
Vultr, IONOS and Contabo's security notices have no feed host-guard can read; add any feed
you trust as a source on the dashboard.

What happens with a bulletin:

1. **It names something installed here, and an update is waiting** (a host package with a
   newer version in apt, a snap with a newer revision, or a Java build at or below a version an
   Oracle matrix lists): it becomes a **finding**. Its tier comes from CISA KEV and the score
   (Oracle's matrix, ALAS's severity, or NVD), and it follows the usual hold, fix, restore point,
   health check and rollback. If OSV or a vendor page already has the same finding, the
   bulletin is added to its sources instead. The finding stays until the update is installed.
2. **It is a bulletin from the cloud this server runs on, about the machines themselves**
   (instances, images, guest agents, the kernel, the hypervisor, CPUs), or an Oracle advisory on
   Oracle Cloud: it is mailed with its summary. The provider patches its own side, and the
   mail marks with ACTION the bulletins that ask customers to do something. An Oracle
   advisory's mail lists its product families and says whether any of them is installed here.
3. **It names a server program or cloud agent installed here, with no update waiting:** it
   is mailed as worth a look.
4. Anything else is only recorded.

One mail per run covers the new bulletins. The daily report counts the day's bulletins.

The first run records the past: only bulletins from the last 45 days are acted on. Oracle's
feed carries no dates, so an Oracle item is dated from its title ("Advisory - December 2026"),
and its advisory page from the title as well when the feed links another month's page.
Snaps are part of the inventory because the clouds ship their guest agents as snaps
(`oracle-cloud-agent`, `amazon-ssm-agent`). A snap fix is `snap refresh`; its undo is
`snap revert` to the revision kept before.

## Tiers

| Tier | When | Mail |
|---|---|---|
| Critical | exploited (CISA KEV); or CVSS 9+ (or 7+ with EPSS 0.5+) in something running | at once (P1), with Fix and Hold reply lines when replies are on |
| Moderate | CVSS 7+ or EPSS 0.1+; a Critical one that is installed but not running, or a library inside an image | one mail per run, and the daily report |
| Low | everything else, and any finding with no fix released yet that is not exploited | the daily report counts them |

A finding with no fix released yet is Low unless it is exploited: there is nothing to install
yet. It moves up when the fix arrives.

## Automatic fixes

Automatic fixes apply to Critical findings only, and only with `AUTO_FIX=critical`:

1. **The hold.** The finding's first mail says when the fix will run, `AUTO_FIX_HOLD_H` (24)
   hours later. Any admin can hold it, or fix it at once, in three ways:
   - by reply ([approvals](APPROVALS.md));
   - on the dashboard;
   - on the server.
2. **The window.** The fix runs inside `FIX_WINDOW` (for example `Sun 03:30-05:00`), or at any
   time when that is empty.
3. **A restore point first:** the old package versions or the old image, `/etc`, and a fresh
   backup.
4. **The fix:**
   - an OS package: `apt-get install --only-upgrade` of exactly the affected packages;
   - a snap (a cloud's guest agent, for example): `snap refresh` of that snap;
   - a container on a floating tag: `docker compose pull` and `up` of that one service.

   Anything else is listed with the manual step: a pinned image, an application dependency
   (shipped through the app's own CI), or a program installed by hand.
5. **A health check after.** If the server is not as healthy as before, the fix is rolled back
   by itself.
6. **A mail with the result,** the restore point, and the command to undo it.

## Settings

See [configuration](CONFIGURATION.md#advisories) for `AUTO_FIX`, `AUTO_FIX_HOLD_H`, `FIX_WINDOW`,
`READER`, `SOURCES_MAX` and the source URLs. `NVD_API_KEY` in `.env` raises NVD's rate limit
(optional).
