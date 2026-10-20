import { connection } from "next/server";
import { slots } from "@/lib/members";

/** GET → the signer slots and whether each is still unclaimed. Public: no port/token/name. */
export async function GET() {
  // Queries the member apps per request — opt out of build-time prerendering.
  await connection();
  return Response.json({ slots: await slots() });
}
