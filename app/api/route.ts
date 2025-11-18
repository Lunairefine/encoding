import { NextResponse } from "next/server";
import { createHash } from "crypto";
import { keccak256 } from "ethers";
import { AbiCoder } from "ethers";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";
import * as dagPB from "@ipld/dag-pb";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type",
  "Access-Control-Allow-Methods": "POST, OPTIONS"
};

export function OPTIONS() {
  return NextResponse.json({}, { headers: cors });
}

export async function POST(req: Request) {
  const body = await req.json();
  const text: string = body.text || "";
  const codec: string = body.codec || "";
  const action: string = body.action || "";
  const types: string[] = body.types || ["string"];

  try {
    let result: any = "";

    if (action === "encode") {
      switch (codec) {
        case "base64":
          result = Buffer.from(text, "utf8").toString("base64");
          break;
        case "hex":
          result = Buffer.from(text, "utf8").toString("hex");
          break;
        case "utf8":
          result = [...new TextEncoder().encode(text)].join(", ");
          break;
        case "sha256":
          result = createHash("sha256").update(text).digest("hex");
          break;
        case "sha3-256":
          result = createHash("sha3-256").update(text).digest("hex");
          break;
        case "keccak256":
          result = keccak256(Buffer.from(text, "utf8"));
          break;
        case "abi":
          result = AbiCoder.defaultAbiCoder().encode(["string"], [text]);
          break;
        case "ipfs": {
          const bytes = new TextEncoder().encode(text);
          const pbNode = dagPB.prepare({ Data: bytes, Links: [] });
          const encoded = dagPB.encode(pbNode);
          const hash = await sha256.digest(encoded);
          result = CID.create(1, dagPB.code, hash).toString();
          break;
        }
        default:
          result = "Unknown codec";
      }
    }

    else if (action === "decode") {
      switch (codec) {
        case "base64":
          result = Buffer.from(text, "base64").toString("utf8");
          break;
        case "hex":
          result = Buffer.from(text, "hex").toString("utf8");
          break;
        case "utf8": {
          const nums = text.split(",").map((x: string) => parseInt(x.trim(), 10));
          result = new TextDecoder().decode(new Uint8Array(nums));
          break;
        }
        case "sha256":
        case "sha3-256":
        case "keccak256":
          result = "Hash cannot be decoded";
          break;
        case "abi":
          result = AbiCoder.defaultAbiCoder().decode(types, text).toString();
          break;
        case "ipfs": {
          const cid = CID.parse(text);
          const prefix = text[0];
          const multibase =
            prefix === "b" ? "base32" :
            prefix === "z" ? "base58btc" :
            prefix === "f" ? "base16" : "unknown";

          result = {
            version: cid.version,
            codec: cid.code,
            multibase,
            multihash: {
              code: cid.multihash.code,
              size: cid.multihash.size,
              digest: Buffer.from(cid.multihash.digest).toString("hex")
            }
          };
          break;
        }
        default:
          result = "Unknown codec";
      }
    }

    return NextResponse.json({ result }, { headers: cors });
  } catch (err: any) {
    return NextResponse.json(
      { error: err.message },
      { status: 500, headers: cors }
    );
  }
}
