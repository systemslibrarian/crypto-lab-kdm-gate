/// <reference lib="webworker" />
/**
 * Exhibit 03's long run, off the main thread. The page can terminate this
 * worker at any time (Stop); the run also stops itself when its time budget
 * is spent and reports itself incomplete — never as a result.
 */
import { webRandom } from '../schemes/bytes';
import { SCHEMES, type SchemeId } from '../schemes/schemes';
import { ADVERSARIES, runCpa } from './indcpa';

export interface CpaRequest {
  readonly scheme: SchemeId;
  readonly adversary: string;
  readonly games: number;
  readonly budgetMs: number;
}

self.onmessage = async (event: MessageEvent<CpaRequest>) => {
  try {
    const { scheme, adversary, games, budgetMs } = event.data;
    const adv = ADVERSARIES.find((a) => a.id === adversary);
    if (!SCHEMES[scheme] || !adv) throw new Error('unknown scheme or adversary');
    const start = performance.now();
    const run = await runCpa({
      scheme: SCHEMES[scheme],
      adversary: adv,
      games,
      random: webRandom,
      shouldStop: () => performance.now() - start > budgetMs,
      onProgress: (done) => self.postMessage({ type: 'progress', done }),
    });
    self.postMessage({ type: 'done', run });
  } catch (error) {
    self.postMessage({ type: 'error', message: error instanceof Error ? error.message : String(error) });
  }
};
