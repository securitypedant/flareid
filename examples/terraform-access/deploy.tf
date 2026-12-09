# Optional step 0, in the same apply: deploy FlareID and set it up, as Horizon
# Inc does. Off by default (deploy_flareid = false) - then FlareID is expected
# to exist already at flareid_base_url, with flareid_api_key minted.
#
# With deploy_flareid = true:
#   1. Terraform generates the bootstrap token and the admin password.
#   2. It runs the installer non-interactively (scripts/deploy.mjs --yes) on
#      flareid_hostname, handing the bootstrap token in - nothing is read back.
#   3. It runs first-run setup with that token: primary domain, administrator,
#      and the API key flareid_api_key (a value you generate once, because the
#      restapi provider needs it at plan time; FlareID stores only its hash).
#   4. Everything in main.tf then runs against it as usual.
#
# Needs Node 20+, npm, curl and this repository on the machine running
# Terraform, and CLOUDFLARE_API_TOKEN with Workers, D1, KV and (for the custom
# domain) Workers Routes permissions as well as Zero Trust. The generated
# secrets live in Terraform state - fine for a lab, worth knowing anywhere else.

variable "deploy_flareid" {
  type        = bool
  default     = false
  description = "Deploy and set up FlareID in this apply (see deploy.tf)."
}

variable "flareid_hostname" {
  type        = string
  default     = ""
  description = "With deploy_flareid: the custom domain FlareID is deployed on (a zone in this account), e.g. idp.example.com. It becomes the issuer."
}

variable "flareid_worker_name" {
  type    = string
  default = "flareid-idp"
}

variable "primary_domain" {
  type        = string
  default     = "example.com"
  description = "With deploy_flareid: the domain sign-in names use (admin@<domain>, ada.lee@<domain>)."
}

variable "admin_username" {
  type    = string
  default = "admin"
}

resource "random_password" "bootstrap_token" {
  count   = var.deploy_flareid ? 1 : 0
  length  = 48
  special = false
}

resource "random_password" "admin" {
  count   = var.deploy_flareid ? 1 : 0
  length  = 24
  special = false
}

locals {
  flareid_url = var.deploy_flareid ? "https://${var.flareid_hostname}" : var.flareid_base_url
}

resource "terraform_data" "flareid_deploy" {
  count            = var.deploy_flareid ? 1 : 0
  triggers_replace = [var.flareid_worker_name, var.flareid_hostname]

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    working_dir = "${path.module}/../.."
    command     = "npm ci --no-audit --no-fund >/dev/null && node scripts/deploy.mjs --yes"
    environment = {
      CLOUDFLARE_ACCOUNT_ID   = var.cloudflare_account_id
      FLAREID_WORKER_NAME     = var.flareid_worker_name
      FLAREID_HOSTNAME        = var.flareid_hostname
      FLAREID_BOOTSTRAP_TOKEN = random_password.bootstrap_token[0].result
    }
  }
}

resource "terraform_data" "flareid_setup" {
  count      = var.deploy_flareid ? 1 : 0
  depends_on = [terraform_data.flareid_deploy]

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    # Waits for the custom domain (certificate issuance can take minutes), then
    # sets up. Re-runs converge: setup is idempotent and the key is keyed on its token.
    command = <<-EOT
      for i in $(seq 1 60); do curl -fsS "$URL/.well-known/openid-configuration" >/dev/null 2>&1 && break; sleep 10; done
      printf '%s' "$BODY" | curl -fsS -X POST "$URL/api/v1/setup" -H "Authorization: Bearer $BOOT" -H "Content-Type: application/json" --data-binary @- >/dev/null \
        || printf '%s' "$BODY" | curl -fsS -X POST "$URL/api/v1/setup" -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" --data-binary @- >/dev/null
    EOT
    environment = {
      URL  = local.flareid_url
      BOOT = random_password.bootstrap_token[0].result
      KEY  = var.flareid_api_key
      BODY = jsonencode({
        domain   = var.primary_domain
        admin    = { username = var.admin_username, password = random_password.admin[0].result }
        api_key  = { name = "terraform", token = var.flareid_api_key }
        complete = true
      })
    }
  }
}

output "flareid_url" {
  value = local.flareid_url
}

output "admin_username" {
  value = var.deploy_flareid ? "${var.admin_username}@${var.primary_domain}" : ""
}

output "admin_password" {
  value       = var.deploy_flareid ? random_password.admin[0].result : ""
  sensitive   = true
  description = "terraform output -raw admin_password. The administrator enrols a second factor at first sign-in."
}
