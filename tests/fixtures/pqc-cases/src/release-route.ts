import type { KeyObject } from "node:crypto";

import { RELEASE_SIGNATURE_HEADER, signRelease } from "./release-signer";

export function serveRelease(
  res: { header(name: string, value: string): void },
  body: string,
  key: KeyObject,
): string {
  const signature = signRelease(body, key);
  res.header(RELEASE_SIGNATURE_HEADER, signature);
  return body;
}
