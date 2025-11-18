import { NextResponse } from "next/server";
import { createHash } from "crypto";
import { keccak256 } from "ethers";
import { AbiCoder } from "ethers";
import { CID } from "multiformats/cid";
import { sha256 } from "multiformats/hashes/sha2";
import * as dagPB from "@ipld/dag-pb";

/* ============================================
   TYPES
============================================ */
type CodecId =
  | "base64"
  | "hex"
  | "utf8"
  | "sha256"
  | "sha3-256"
  | "keccak256"
  | "abi"
  | "ipfs";

type Action = "encode" | "decode";

interface ReqBody {
  text: string;
  codec: CodecId;
  action: Action;
  types?: string[];
}

/* ============================================
   ROUTE HANDLER
============================================ */
export async function POST(req: Request) {
  const body = (await req.json()) as Partial<ReqBody>;

  const text = body.text ?? "";
  const codec = body.codec as CodecId;
  const action = body.action as Action;
  const types = body.types || ["string"];

  try {
    let result: any = "";

    /* ============================================
       ENCODE
    ============================================ */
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

        case "abi": {
          const coder = AbiCoder.defaultAbiCoder();
          result = coder.encode(["string"], [text]);
          break;
        }

        case "ipfs": {
          const bytes = new TextEncoder().encode(text);
          const pbNode = dagPB.prepare({ Data: bytes, Links: [] });

          const serialized = dagPB.encode(pbNode);
          const hash = await sha256.digest(serialized);

          result = CID.create(1, dagPB.code, hash).toString();
          break;
        }

        default:
          result = "Unknown codec";
      }
    }

    /* ============================================
       DECODE
    ============================================ */
    else if (action === "decode") {
      switch (codec) {
        case "base64":
          result = Buffer.from(text, "base64").toString("utf8");
          break;

        case "hex":
          result = Buffer.from(text, "hex").toString("utf8");
          break;

        case "utf8": {
          const nums = text
            .split(",")
            .map((x: string) => parseInt(x.trim(), 10));

          result = new TextDecoder().decode(new Uint8Array(nums));
          break;
        }

        case "sha256":
        case "sha3-256":
        case "keccak256":
          result = "Hash cannot be decoded (one-way)";
          break;

        case "abi": {
          const coder = AbiCoder.defaultAbiCoder();
          result = coder.decode(types, text).toString();
          break;
        }

        case "ipfs": {
  const cid = CID.parse(text);

  // detect multibase from prefix
  const prefix = text[0];
  let multibase = "unknown";

  switch (prefix) {
    case "b":
      multibase = "base32";
      break;
    case "z":
      multibase = "base58btc";
      break;
    case "f":
      multibase = "base16";
      break;
  }

  result = {
    version: cid.version,
    codec: cid.code,
    multibase,
    multihash: {
      code: cid.multihash.code,
      size: cid.multihash.size,
      digest: Buffer.from(cid.multihash.digest).toString("hex"),
    },
  };
  break;
        }

        default:
          result = "Unknown codec";
      }
    }

    return NextResponse.json({ result });
  } catch (err: unknown) {
    const message =
      err instanceof Error ? err.message : String(err);
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
