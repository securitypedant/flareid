# Wires a deployed FlareID into Cloudflare Zero Trust end to end, and seeds it
# with a directory, in one apply (step 2 of 2 - README.md):
#
#   1. Generates the OIDC client_id / client_secret here, so the same values
#      can be handed to both sides (nothing has to flow back).
#   2. Registers that client in FlareID via its API (POST /api/v1/clients is
#      idempotent on a supplied client_id, so re-applies converge).
#   3. Creates the Generic OIDC identity provider in Zero Trust with SCIM
#      enabled, which yields a scim_base_url and a generated secret.
#   4. Points FlareID's outbound SCIM at that endpoint, so users and groups
#      flow into Access and group names appear in the policy builder.
#   5. Imports a directory - users, groups, managers - from a JSON bundle
#      (directory.example.json by default), again whenever the file changes.
#   6. Creates Access groups that match FlareID groups by the groups claim.
#   7. Optionally creates an Access application allowed to some of them.
#
# FlareID has no Terraform provider, so the FlareID side uses the generic
# Mastercard/restapi provider against its REST API, and the import a small
# local-exec (curl) because it is a POST with no resource to read back.

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = ">= 5.0"
    }
    restapi = {
      source  = "Mastercard/restapi"
      version = ">= 1.18"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

# Authenticate with CLOUDFLARE_API_TOKEN (needs Zero Trust write).
provider "cloudflare" {}

provider "restapi" {
  uri                   = local.flareid_url
  write_returns_object  = true
  create_returns_object = true
  headers = {
    Authorization = "Bearer ${var.flareid_api_key}"
    Content-Type  = "application/json"
  }
}

# Terraform generates the credential and supplies it to both sides.
resource "random_id" "access_client" {
  byte_length = 16
}
resource "random_password" "access_secret" {
  length  = 48
  special = false
}

locals {
  access_callback = "https://${var.cloudflare_team_name}.cloudflareaccess.com/cdn-cgi/access/callback"
}

# --- FlareID side: register Access as a trusted OIDC client ----------------
# GET/PATCH/DELETE /api/v1/clients/{client_id} give the object real CRUD;
# re-registering the same client_id updates rather than colliding.
resource "restapi_object" "flareid_access_client" {
  depends_on    = [terraform_data.flareid_setup]
  path          = "/api/v1/clients"
  id_attribute  = "client_id"
  create_path   = "/api/v1/clients"
  read_path     = "/api/v1/clients/{id}"
  update_method = "PATCH"
  update_path   = "/api/v1/clients/{id}"
  destroy_path  = "/api/v1/clients/{id}"

  data = jsonencode({
    name           = "Cloudflare Access"
    client_id      = random_id.access_client.hex
    client_secret  = random_password.access_secret.result
    redirect_uris  = [local.access_callback]
    client_type    = "confidential"
    trusted        = true
    allowed_claims = ["profile", "email", "groups"]
  })
}

# --- Cloudflare side: Generic OIDC identity provider -----------------------
resource "cloudflare_zero_trust_access_identity_provider" "flareid" {
  account_id = var.cloudflare_account_id
  name       = var.idp_name
  type       = "oidc"
  config = {
    client_id     = random_id.access_client.hex
    client_secret = random_password.access_secret.result
    auth_url      = "${local.flareid_url}/authorize"
    token_url     = "${local.flareid_url}/token"
    certs_url     = "${local.flareid_url}/jwks.json"
    scopes        = ["openid", "email", "profile", "groups"]
    claims        = ["groups", "email"]
  }
  # Enabling SCIM makes Access compute scim_base_url and a one-time secret.
  scim_config = {
    enabled                  = true
    user_deprovision         = true
    group_deprovision        = true
    seat_deprovision         = false
    identity_update_behavior = "automatic"
  }
}

# --- FlareID side: push users and groups to Access's SCIM endpoint ----------
# The config is a singleton (no per-object id), so the resource id is fixed
# and every lifecycle step targets the same URL; destroy clears it, which is
# also how FlareID forgets the credential.
resource "restapi_object" "flareid_scim" {
  path          = "/api/v1/scim/config"
  object_id     = "scim"
  create_path   = "/api/v1/scim/config"
  read_path     = "/api/v1/scim/config"
  update_method = "POST"
  update_path   = "/api/v1/scim/config"
  destroy_method = "POST"
  destroy_path   = "/api/v1/scim/config"
  destroy_data   = jsonencode({ endpoint = "", secret = "" })

  data = jsonencode({
    endpoint = cloudflare_zero_trust_access_identity_provider.flareid.scim_config.scim_base_url
    secret   = cloudflare_zero_trust_access_identity_provider.flareid.scim_config.secret
    scope    = { mode = "all" }
  })
}

# --- Directory: users, groups and managers from a bundle --------------------
# The bundle is the same JSON /api/v1/directory/import takes (docs/api.md).
# Import is idempotent ("merge" by default): re-applying changes nothing, and
# editing the file re-imports it. With sample_password set, every imported
# person gets it, so the example can be signed in to straight away.
locals {
  bundle_raw = jsondecode(file(var.directory_file))
  bundle = merge(local.bundle_raw, var.sample_password == "" ? {} : {
    users = [for u in local.bundle_raw.users : merge(u, { password = var.sample_password })]
  }, var.directory_domain == "" ? {} : { domain = var.directory_domain })
}

resource "terraform_data" "directory" {
  triggers_replace = sha256(jsonencode(local.bundle))
  # SCIM first, so the import is pushed to Access as it lands.
  depends_on = [restapi_object.flareid_scim]

  provisioner "local-exec" {
    interpreter = ["/bin/sh", "-c"]
    command     = <<-EOT
      printf '%s' "$BUNDLE" | curl -fsS -X POST "$FLAREID_URL/api/v1/directory/import" \
        -H "Authorization: Bearer $FLAREID_KEY" -H "Content-Type: application/json" --data-binary @- >/dev/null
    EOT
    environment = {
      FLAREID_URL = local.flareid_url
      FLAREID_KEY = var.flareid_api_key
      BUNDLE      = jsonencode(local.bundle)
    }
  }
}

# --- Access groups, matched on FlareID's groups claim at sign-in ------------
# These work on the very first login (no SCIM sync needed): Access reads the
# groups claim FlareID puts in the id_token.
resource "cloudflare_zero_trust_access_group" "flareid" {
  for_each   = var.access_groups
  account_id = var.cloudflare_account_id
  name       = each.key
  include = [{
    oidc = {
      claim_name           = "groups"
      claim_value          = each.value
      identity_provider_id = cloudflare_zero_trust_access_identity_provider.flareid.id
    }
  }]
}

# --- Optional: an example Access application behind the new IdP -------------
resource "cloudflare_zero_trust_access_application" "example" {
  count                     = var.example_app_domain == "" ? 0 : 1
  account_id                = var.cloudflare_account_id
  name                      = var.example_app_name
  type                      = "self_hosted"
  domain                    = var.example_app_domain
  session_duration          = "24h"
  allowed_idps              = [cloudflare_zero_trust_access_identity_provider.flareid.id]
  auto_redirect_to_identity = true
  policies = [{
    name       = "FlareID: ${join(", ", var.example_app_groups)}"
    decision   = "allow"
    precedence = 1
    include    = [for g in var.example_app_groups : { group = { id = cloudflare_zero_trust_access_group.flareid[g].id } }]
  }]
}
