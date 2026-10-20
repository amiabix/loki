import { connection } from "next/server";
import { memberIds } from "@/lib/members";

/** GET → the member ids for the login picker. Public: carries no port or token. */
export async function GET() {
  // Read the runtime access map per request — opt out of build-time prerendering.
  await connection();
  return Response.json({ members: memberIds() });
}
