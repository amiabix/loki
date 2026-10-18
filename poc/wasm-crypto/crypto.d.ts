export type Bytes = Uint8Array;
export interface MemberPacket { member: number; bytes: Bytes }
export interface DkgPart1 { sealedState: Bytes; package: Bytes }
export interface DkgPart2 { sealedState: Bytes; outgoing: MemberPacket[] }
export interface DkgPart3 { sealedShare: Bytes; publicPackage: Bytes; groupAk: Bytes }
export interface Commitment { sealedNonces: Bytes; commitments: Bytes }
export interface CompactAction {
  nullifier: Bytes; cmx: Bytes; ephemeralKey: Bytes; encCiphertext: Bytes;
}
export interface SpendNote {
  recipient: Bytes; valueZat: number; rho: Bytes; rseed: Bytes;
  version: 2 | 3; nullifier: Bytes; cmx: Bytes;
}
export interface CandidateNote { note: SpendNote; alpha: Bytes }
export interface CandidateRequest {
  network: 'regtest' | 'testnet'; fvk: Bytes; notes: CandidateNote[];
  recipient: Bytes; amountZat: number; memo: string;
  targetHeight: number; expiryHeight: number;
}
export interface Witness { spendIndex: number; position: number; siblings: Bytes[] }
export class Profile { private constructor(); publicKey(): Bytes; free(): void }
export function apiVersion(): number;
export function zip2005Version(): string;
export function createProfile(passphrase: string): Bytes;
export function unlock(sealed: Bytes, passphrase: string): Profile;
export function sealShare(share: Bytes, passphrase: string): Bytes;
export function unsealShare(sealed: Bytes, passphrase: string): Bytes;
export function dkgPart1(member: number, threshold: number, members: number, passphrase: string): DkgPart1;
export function dkgPart2(sealedState: Bytes, passphrase: string, round1: MemberPacket[]): DkgPart2;
export function dkgPart3(sealedState: Bytes, passphrase: string, incoming: MemberPacket[]): DkgPart3;
export function commit(sealedShare: Bytes, passphrase: string): Commitment;
export function makeSigningPackage(commitments: MemberPacket[], message: Bytes): Bytes;
export function createRandomizer(publicPackage: Bytes, commitments: MemberPacket[]): Bytes;
export function sign(sealedShare: Bytes, passphrase: string, sealedNonces: Bytes, signingPackage: Bytes, randomizer: Bytes): Bytes;
export function aggregate(signingPackage: Bytes, randomizer: Bytes, publicPackage: Bytes, shares: MemberPacket[]): Bytes;
export function deriveFvk(groupAk: Bytes, groupSk: Bytes): Bytes;
export function externalAddress(fvk: Bytes): Bytes;
export function trialDecrypt(actions: CompactAction[], fvk: Bytes): SpendNote[];
export function buildCandidate(request: CandidateRequest): Bytes;
export function candidateSighash(pczt: Bytes): Bytes;
export function spendIndex(pczt: Bytes, nullifier: Bytes): number;
export function applySignature(pczt: Bytes, spendIndex: number, signature: Bytes): Bytes;
export function prove(signedPczt: Bytes, approvedSighash: Bytes, anchor: Bytes, witnesses: Witness[]): Bytes;
