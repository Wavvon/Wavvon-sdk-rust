// The TypeScript half of the cross-SDK DM check in smoke_tier2.rs. Not meant
// to be run by hand: the Rust example spawns it.
//
//   WAVVON_SMOKE_HUB, WAVVON_SMOKE_TS_SDK (path to @wavvon/sdk dist/index.js),
//   PEER_SEED (this peer's seed, hex), PEER_OTHER (the Rust side's public key)
//
// Prints READY once its DH key is published, waits for the Rust side's
// conversation, reads it and answers, then opens a conversation of its own.

import { pathToFileURL } from "node:url";

const sdk = await import(pathToFileURL(process.env.WAVVON_SMOKE_TS_SDK).href);
const { WavvonClient, Dms, publishDhKey } = sdk;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const text = (m) => m.content?.content ?? `ERR(${m.error?.kind ?? ""} ${m.error?.message})`;

const client = new WavvonClient({ hubUrl: process.env.WAVVON_SMOKE_HUB, seed: process.env.PEER_SEED });
await client.login();
await publishDhKey(client);
const dms = new Dms(client);
const other = process.env.PEER_OTHER;
console.log("READY");

let conv;
for (let i = 0; i < 120 && !conv; i++) {
  await sleep(500);
  conv = (await dms.conversations()).find((c) => c.members.includes(other));
}
if (!conv) throw new Error("no conversation from the Rust side");
let got = [];
for (let i = 0; i < 20 && got.length < 2; i++) {
  got = await dms.messages(conv.id);
  if (got.length < 2) await sleep(500);
}
console.log(`GOT ${JSON.stringify(got.map(text))}`);
await dms.sendText(conv.id, "reply from TS");
console.log("REPLIED");
await sleep(500);
const mine = await dms.createConversation(other);
await dms.sendText(mine.id, "TS first");
console.log(`CONV2 ${mine.id}`);
process.exit(0);
