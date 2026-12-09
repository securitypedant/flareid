variable "flareid_base_url" {
  type        = string
  default     = ""
  description = "An existing FlareID, e.g. https://idp.example.com. Ignored with deploy_flareid (flareid_hostname is used)."
}

variable "flareid_api_key" {
  type        = string
  sensitive   = true
  description = "FlareID API key with scope admin. With deploy_flareid, choose it yourself - echo flareid_sk_$(openssl rand -hex 24) - and setup creates it."
  validation {
    condition     = startswith(var.flareid_api_key, "flareid_sk_") && length(var.flareid_api_key) >= 43
    error_message = "Expected flareid_sk_ followed by at least 32 characters, e.g. echo flareid_sk_$(openssl rand -hex 24)."
  }
}

variable "cloudflare_account_id" {
  type        = string
  description = "The Cloudflare account that owns the Zero Trust organisation."
}

variable "cloudflare_team_name" {
  type        = string
  description = "The Zero Trust team name - the <team> in <team>.cloudflareaccess.com."
}

variable "idp_name" {
  type        = string
  default     = "FlareID"
  description = "Display name of the identity provider in Zero Trust."
}

variable "example_app_domain" {
  type        = string
  default     = ""
  description = "If set (e.g. app.example.com), creates an example Access application gated by the FlareID IdP."
}

variable "example_app_name" {
  type        = string
  default     = "FlareID demo app"
}


variable "directory_file" {
  type        = string
  default     = "directory.example.json"
  description = "Directory bundle to import (users, groups, managers) - the JSON POST /api/v1/directory/import takes. The sample company is directory.example.json."
}

variable "directory_domain" {
  type        = string
  default     = ""
  description = "Domain imported usernames sign in with (ada.lee -> ada.lee@<domain>). Empty: FlareID's primary domain from setup."
}

variable "sample_password" {
  type        = string
  default     = ""
  sensitive   = true
  description = "If set, every imported person gets this password, so the example can be signed in to at once. Leave empty for a real directory (people then sign in via invitation or reset)."
}

variable "access_groups" {
  type        = map(string)
  description = "Access groups to create: Access group name => FlareID group name (matched on the groups claim)."
  default = {
    "FlareID: All Employees" = "All Employees"
    "FlareID: Engineering"   = "Engineering"
    "FlareID: Finance"       = "Finance"
    "FlareID: Sales"         = "Sales"
    "FlareID: Executives"    = "Executives"
  }
}

variable "example_app_groups" {
  type        = list(string)
  default     = ["FlareID: Engineering"]
  description = "Keys of access_groups the example application allows."
  validation {
    condition     = length(var.example_app_groups) > 0
    error_message = "List at least one access_groups key."
  }
}
