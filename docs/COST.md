# Running cost

Monitoring tells you the server is healthy; it rarely tells you what it costs or
whether it is too big. host-guard's daily report ends with both, from the same
numbers it already measures, priced by the provider the server actually runs on
(`sudo hostguard cost` shows it now).

## What the report shows

On AWS:

```
== Running cost (estimate, AWS list prices published 2026-12-01, eu-central-1)
Instance t3.small (2 vCPU, 2 GB) at $0.0240/h, disk 20 GB, public IPv4 yes
Per day $0.76, per month $23.13
  instance         $17.52 a month
  disk (EBS gp3)   $1.90 a month
  public IPv4      $3.65 a month
  internet egress  $0.00 a month
  backups (S3)     $0.06 a month
Usage (24 h): CPU avg 4% peak 22%, memory avg 41% peak 55%, disk used 9 GB, internet egress 0.1 GB/day
Instance and disk by service (half CPU, half memory share):
  app            $11.40 a month   (CPU 2.1%, memory 520 MB)
  db             $8.02 a month   (CPU 1.0%, memory 380 MB)
Where it could cost less:
  Graviton t4g.small (same 2 vCPU, 2 GB): $14.02 a month for the instance instead of $17.52; first check that every image in the stack has an arm64 build
  Savings Plans or reserved instances lower the instance price for a 1 or 3 year commitment (AWS Pricing Calculator)
```

On a VPS whose provider publishes its plans:

```
== Running cost (estimate, Vultr, Vultr plan list (api.vultr.com), prices of 2026-12-27)
Note: matched by size (2 vCPU, 3.8 GB seen); INSTANCE_TYPE names the plan exactly
Machine vc2-2c-4gb (2 vCPU, 4 GB), disk 80 GB
Per day $0.66, per month $20.00
  plan (disk and transfer included) $20.00 a month
Where it could cost less:
  Smaller: peak CPU 9%, peak memory 0.8 GB of 4; vc2-1c-2gb (1 vCPU, 2 GB) is $10.00 a month
```

Where no official price list can be read, the price an admin entered:

```
== Running cost (price you entered for Example VPS on 2026-12-27)
Machine unknown, disk 40 GB
Per day EUR 0.25, per month EUR 7.50
  plan (the price you entered) EUR 7.50 a month
```

(Example figures.) It is an estimate from list prices: no billing access, no
account credentials, no billing-API charges.

## Where each price comes from

| Runs on | Official source | Key |
|---|---|---|
| AWS | AWS's public price files (EC2, EBS, data transfer, VPC, S3, Lightsail) | none |
| Azure | Azure Retail Prices API (`prices.azure.com`), the size and region from the metadata service; its own 1 and 3 year reservation prices as ideas | none |
| Oracle Cloud | Oracle's public price list (`apexapps.oracle.com`), per OCPU and GB hour for the shape's family, the free monthly Ampere hours counted; the same OCPUs and memory on the other families as ideas | none |
| Linode (Akamai) | its public plan list (`api.linode.com/v4/linode/types`), with the region's price when `PROVIDER_REGION` names one | none |
| Vultr | its public plan list (`api.vultr.com/v2/plans`), only plans offered in `PROVIDER_REGION` when set | none |
| OVHcloud | its public VPS catalog (`api.ovh.com`, `OVH_SUBSIDIARY`, default `IE`, in that catalog's currency), the cheapest price without a commitment per model | none |
| Google Cloud | the Cloud Billing Catalog API, per core and GB hour of the machine family in the region | `GCP_BILLING_KEY`: an API key restricted to the Cloud Billing API |
| DigitalOcean | `api.digitalocean.com/v2/sizes` | `DO_TOKEN`: a read-only token |
| Hetzner | `api.hetzner.cloud/v1/server_types` (gross monthly price; arm64 plans named) | `HETZNER_TOKEN`: a read-only project token |
| anything else (Contabo, Hostinger, Scaleway, UpCloud, IONOS, bare metal) | the provider and monthly price you entered | none |

Keys live only in `/etc/host-guard/.env` (root, 600), are sent only in a request header, and
never appear in a URL, a log, the state or the report.

Only those hosts are ever asked, over https with the certificate checked (and only public
addresses, through every redirect). Each answer is capped in size and read defensively: a
missing, wrong or odd field drops that entry, never the report. The parsed price list is
cached for a day in `/var/lib/host-guard/pricing.json`; when the source cannot be read, the
last known price is used and the report says so and from when.

A VPS's plan is found by this machine's vCPUs and memory (the kernel sees a little less than
the plan names); `INSTANCE_TYPE` names it exactly (Linode `g6-standard-2`, Vultr `vc2-2c-4gb`,
DigitalOcean `s-2vcpu-4gb`, Hetzner `cx22`, an OVHcloud plan code).

The ideas come from the same provider's own offer: a cheaper plan at least as big, a smaller
one when the peaks leave room (memory at least 1.5 times the peak), the provider's
reservations, another family of the same size. AWS's ideas (Graviton, Lightsail, Savings
Plans) show only on AWS. Clouds priced per hour (Azure, Google Cloud, Oracle Cloud) show the
compute only, and say that disk and traffic are on the provider's own price pages.

## Entering a price

```bash
sudo hostguard setup                          # asks for the provider, monthly price and currency
sudo hostguard setup --provider "Example VPS" --monthly 7.50 --currency EUR
```

The installer asks the same once where no price list can be read (or takes
`--provider NAME --monthly-price N --currency EUR`). It is kept in `guard.conf` as
`PRICE_PROVIDER`, `PRICE_MONTH`, `PRICE_CURRENCY`. A `PRICE_HOUR` set before 0.7.1 still counts
as an entered price. `USD_INR` adds rupees to dollar figures.

## How it is worked out

```mermaid
flowchart LR
    s["usage sample every 5 min<br/>CPU, memory, disk, network,<br/>each container's share"] --> u["24 h averages and peaks"]
    m["the cloud's metadata service, or<br/>the machine's firmware and size"] --> w{"provider"}
    w -->|AWS| a["AWS public price files"]
    w -->|"Azure, Oracle, Linode,<br/>Vultr, OVHcloud"| k["its keyless official list"]
    w -->|"Google Cloud, DigitalOcean,<br/>Hetzner"| t["its API, read-only key in .env"]
    w -->|anything else| p["the price you entered"]
    a --> e["estimate"]
    k --> e
    t --> e
    p --> e
    u --> e
    e --> r["daily report:<br/>per day, per month, per service,<br/>per managed node, ideas from<br/>the same provider"]
```

| Line (AWS) | From |
|---|---|
| Instance | the instance type (metadata, or `INSTANCE_TYPE`) at the region's on-demand price |
| Disk | the root volume's size (or `EBS_GB`) at the gp3 price |
| Public IPv4 | AWS charges for every public IPv4 address; on when the instance has one (`PUBLIC_IPV4=auto`) |
| Internet egress | measured bytes out of the network interface |
| Backups (S3) | the newest backup's size times `S3_RETENTION_DAYS` copies, when `S3_BUCKET` is set |

Everywhere: per service splits the priced lines by each container's measured share (half
CPU, half memory); per managed node only for EdgeShell, with `EDGESHELL_KEY` set.

## Using it to cut the bill

1. Let a week of reports come in: averages and peaks need normal weekly traffic.
2. If the peaks stay well under half of the machine, try the suggested smaller
   plan in a quiet hour (take a backup first).
3. Commit only after a week on the new size: then the provider's reservation or
   savings plan lowers the price further.
4. Keep watching the report: if memory or CPU peaks climb after the change, the
   health check will tell you before users do.
