output "identity_provider_id" {
  value       = cloudflare_zero_trust_access_identity_provider.flareid.id
  description = "Zero Trust identity provider id - attach it to other applications' allowed_idps."
}

output "scim_base_url" {
  value       = cloudflare_zero_trust_access_identity_provider.flareid.scim_config.scim_base_url
  description = "The Access SCIM endpoint FlareID is now pushing to."
}

output "flareid_client_id" {
  value = random_id.access_client.hex
}

output "access_group_ids" {
  value       = { for k, g in cloudflare_zero_trust_access_group.flareid : k => g.id }
  description = "Access group ids, for policies on your own applications."
}

output "example_app_url" {
  value       = var.example_app_domain == "" ? "" : "https://${var.example_app_domain}"
  description = "Open it in a private window and sign in as someone in the allowed groups."
}
