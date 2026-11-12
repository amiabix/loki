#!/usr/bin/env node
// Run with node --experimental-strip-types after stopping old signers, before Next starts.
import { respawnSigners } from "../src/lib/members.ts";

await respawnSigners();
