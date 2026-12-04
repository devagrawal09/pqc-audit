resource "tls_private_key" "ci" {
  algorithm = "ECDSA"
  ecdsa_curve = "P384"
}
