// The TypeScript half of the cross-SDK DM check in smoke_tier2.rs. Not meant
// to be run by hand: the Rust example spawns it.
//
//   WAVVON_SMOKE_HUB, WAVVON_SMOKE_TS_SDK (path to @wavvon/sdk dist/index.js),
//   PEER_OTHER (the Rust side's identity id), WAVVON_SMOKE_INVITE (inherited, for an
//   invite-only hub)
//
// Makes its own identity and names the hub as its home hub. Prints
// `READY <identity id>` once its device key is published, waits for the Rust side's
// conversation, reads it and answers, then opens a conversation of its own.

import { pathToFileURL } from "node:url";

const sdk = await import(pathToFileURL(process.env.WAVVON_SMOKE_TS_SDK).href);
const { IdentityKeys, WavvonClient, publishHomeHubs } = sdk;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const text = (m) => m.content?.content ?? `ERR(${m.error?.kind ?? ""} ${m.error?.message})`;

const hubUrl = process.env.WAVVON_SMOKE_HUB;
const keys = await IdentityKeys.create({ deviceLabel: "smoke TS peer" });
const client = new WavvonClient({ hubUrl, identity: keys, inviteCode: process.env.WAVVON_SMOKE_INVITE || undefined });
await client.login();
const published = await publishHomeHubs(keys, [hubUrl.replace(/\/+$/, "")]);
if (published.accepted.length !== 1) throw new Error("the hub did not take the home hub list");
await client.devices().start();
const dms = client.dms();
const other = process.env.PEER_OTHER;
console.log(`READY ${keys.identityId}`);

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
