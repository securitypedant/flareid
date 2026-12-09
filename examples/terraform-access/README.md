# FlareID + Cloudflare Zero Trust, end to end

A working setup in two steps: deploy FlareID, then one `terraform apply` that
connects it to Cloudflare Zero Trust and seeds it with a sample company.

What you end up with:

- FlareID deployed in your account, set up, with an administrator.
- **Sixteen sample people** in Engineering, Finance, Sales and Executives, plus
  a dynamic **All Employees** group, managers and job titles included
  (`directory.example.json`; use your own file instead if you like).
- FlareID as a **login method in Zero Trust** (OIDC), with **SCIM** pushing
  users and groups into Access.
- **Access groups** matching the FlareID groups, by the `groups` claim.
- Optionally, a sample **Access application** that only Engineering can open.

## You need

- Node 20+, `curl`, Terraform 1.5+ (or OpenTofu), on macOS or Linux.
- A Cloudflare account with Zero Trust, and your team name
  (`https://<team>.cloudflareaccess.com`).
- A Cloudflare API token for Terraform with **Account → Zero Trust → Edit**
  and **Account → Access: Apps and Policies → Edit**, exported as
  `CLOUDFLARE_API_TOKEN`.

## Step 1: deploy FlareID

From the repository root:

```sh
npm install
npm run deploy:cli
```

Use a custom domain if you can (for example `idp.example.com`). At the end,
answer **yes** to *"Finish setup now and prepare the Terraform example"*: the
installer creates the administrator, mints an API key for Terraform and writes
`examples/terraform-access/terraform.tfvars` for you. It prints the
administrator's password once.

(Already deployed and set up? Copy `terraform.tfvars.example` to
`terraform.tfvars` and fill it in, with an API key from
**Admin → Integrations → API keys**, scope `admin`.)

## Step 2: connect Zero Trust and seed the directory

```sh
cd examples/terraform-access
export CLOUDFLARE_API_TOKEN=...      # the Zero Trust token above
terraform init
terraform apply
```

To also create the sample application, set `example_app_domain` in
`terraform.tfvars` to a hostname on one of your zones (for example
`app.example.com`) before applying.

## Try it

1. Open the sample application (`terraform output example_app_url`) in a
   private window. Access redirects you to FlareID.
2. Sign in as an engineer, for example `morgan.lee@<your domain>`, with the
   `sample_password` from `terraform.tfvars`. You're let in.
3. Try `jamie.rossi` (Finance): Access refuses, because the policy only allows
   Engineering.
4. In Zero Trust, open **Settings → Authentication → FlareID**: the users and
   groups arrived over SCIM.

## Change it

| To | Do |
|---|---|
| Use your own people | Point `directory_file` at your bundle (the JSON `POST /api/v1/directory/import` takes; see `docs/api.md`) and apply. Editing the file re-imports it. |
| Use real passwords | Leave `sample_password` empty. People then sign in through an invitation or reset link (email must be set up). |
| Map other groups | Edit `access_groups`: Access group name ⇒ FlareID group name. |
| Gate your own apps | Use `identity_provider_id` and `access_group_ids` from `terraform output` in your own Access applications. |

## Tear it down

`terraform destroy` removes the Zero Trust side and the OIDC client, and clears
FlareID's SCIM target. Imported people stay in FlareID (deleting a directory
is not something an apply should do); remove them in the admin console or
with `"mode": "replace"` and an empty bundle.
