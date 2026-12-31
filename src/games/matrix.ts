/**
 * Exhibit 05's table: every scheme in every game, each cell a real run.
 *   IND-CPA:  the repeat-test adversary, N games, the page's alarm rule.
 *   Mauling:  N mauling experiments (XOR a random Δ into the message bytes).
 *   KDM:      N key-recovery games (one identity query, read the key, compare).
 *   Forgery:  N ciphertexts written without the key from the format alone (review K2):
 *             how many the receiver accepts — the ciphertext-integrity column.
 */
import { SCHEME_IDS, SCHEMES, type SchemeId } from '../schemes/schemes';
import type { RandomBytes } from '../schemes/bytes';
import { ADVERSARIES, runCpa, summarize } from './indcpa';
import { playKdmRecovery } from './kdm';
import { runMaul } from './maul';
import { runForge } from './forge';

export interface MatrixRow {
  readonly scheme: SchemeId;
  readonly cpa: { readonly games: number; readonly wins: number; readonly found: boolean };
  readonly maul: { readonly games: number; readonly wins: number };
  readonly kdm: { readonly games: number; readonly recovered: number };
  readonly forge: { readonly games: number; readonly accepted: number };
}

export async function runMatrix(games: number, random: RandomBytes, onRow?: (row: MatrixRow) => void): Promise<MatrixRow[]> {
  const repeat = ADVERSARIES.find((a) => a.id === 'repeat')!;
  const rows: MatrixRow[] = [];
  for (const id of SCHEME_IDS) {
    const scheme = SCHEMES[id];
    const cpa = await runCpa({ scheme, adversary: repeat, games, random });
    const maul = await runMaul(scheme, games, random);
    let recovered = 0;
    for (let i = 0; i < games; i++) if ((await playKdmRecovery(scheme, random)).recovered) recovered++;
    const forge = await runForge(scheme, games, random);
    const row: MatrixRow = {
      scheme: id,
      cpa: { games: cpa.games, wins: cpa.wins, found: summarize(cpa).found },
      maul: { games, wins: maul.wins },
      kdm: { games, recovered },
      forge,
    };
    rows.push(row);
    onRow?.(row);
  }
  return rows;
}
