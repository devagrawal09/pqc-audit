import { type KeyObject, sign } from "node:crypto";

export function signBlob(data: Buffer, key: KeyObject): Buffer {
  return sign(null, data, key);
}
