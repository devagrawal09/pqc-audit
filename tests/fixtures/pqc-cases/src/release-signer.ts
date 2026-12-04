import { type KeyObject, sign as signBytes } from "node:crypto";

export const RELEASE_SIGNATURE_HEADER = "x-example-release-signature-ed25519";

export function signRelease(body: string, key: KeyObject): string {
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("An Ed25519 key is required.");
  }
  return signBytes(null, Buffer.from(body, "utf8"), key).toString("base64");
}
