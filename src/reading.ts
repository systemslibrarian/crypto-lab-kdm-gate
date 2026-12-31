import {
  readingEntries,
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The Scope & sources panel and the Challenge card also point at papers from inside their own
 * panels. They name each paper by its DOI (or official source) in the Further reading list, with
 * the short name the card's links show. */

const GM = '10.1016/0022-0000(84)90070-9';
const BDJR = '10.1109/SFCS.1997.646128';
const BRS = '10.1007/3-540-36492-7_6';
const GCMSPEC = '10.6028/NIST.SP.800-38D';
const BHHO = '10.1007/978-3-540-85174-5_7';
const CL = '10.1007/3-540-44987-6_7';
const BHY = '10.1007/978-3-642-01001-9_1';
const DDN = '10.1137/S0097539795291562';
const BDPR = '10.1007/BFb0055718';
const BN = '10.1007/3-540-44448-3_41';
const SHORT_NAMES: Readonly<Record<string, string>> = {
  [GM]: 'Goldwasser and Micali (JCSS 1984)',
  [BDJR]: 'Bellare, Desai, Jokipii and Rogaway (FOCS 1997)',
  [BRS]: 'Black, Rogaway and Shrimpton (SAC 2002)',
  [GCMSPEC]: 'NIST SP 800-38D (2007)',
  [BHHO]: 'Boneh, Halevi, Hamburg and Ostrovsky (CRYPTO 2008)',
  [CL]: 'Camenisch and Lysyanskaya (EUROCRYPT 2001)',
  [BHY]: 'Bellare, Hofheinz and Yilek (EUROCRYPT 2009)',
  [DDN]: 'Dolev, Dwork and Naor (SIAM J. Comput. 2000)',
  [BDPR]: 'Bellare, Desai, Pointcheval and Rogaway (CRYPTO 1998)',
  [BN]: 'Bellare and Namprempre (ASIACRYPT 2000)',
};

const keyOf = (record: ReadingRecord): string => record.doi ?? record.officialSource ?? '';

function paperFromList(key: string): ReadingPaper {
  const record = READING_LIST.find((entry) => keyOf(entry) === key);
  const short = SHORT_NAMES[key];
  if (!record || !short) throw new Error(`An exhibit cites ${key}, which is not in src/reading.json.`);
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: record.catalogId ?? key,
    checkedUtc: record.checkedUtc,
  };
}

/** Exhibit id (an element id on the page) to the Further reading entries its panel cites, with the
 * panel's own sentence. The same sentences, each after its exhibit label, make up those entries'
 * notes in src/reading.json. */
export const EXHIBIT_NOTES = {
  'panel-game': [
    { paper: GM, why: 'Where security as a game begins: an adversary must not be able to tell encryptions apart, and encryption must therefore be randomized. Section 5.1 already warns about encrypting messages the adversary cannot produce on its own.' },
    { paper: BDJR, why: 'Chosen-plaintext security for symmetric encryption as a game with an oracle, in left-or-right and real-or-random forms, with advantage measured as a concrete number.' },
  ],
  'panel-envelope': [
    { paper: BRS, why: 'Section 2 gives the separating example this envelope makes fixed-length: output 0 followed by an ordinary ciphertext when the message is not the key, and 1 followed by the key when it is.' },
    { paper: GCMSPEC, why: 'The standard for AES-GCM, the authenticated cipher inside the envelope’s 00 branch: a 96-bit nonce, the ciphertext and a 128-bit tag.' },
  ],
  'panel-cpa': [
    { paper: BRS, why: 'Section 3 states the chosen-plaintext game this exhibit runs: a Real oracle encrypts each message asked for, a Fake oracle encrypts that many zero bits, and the advantage is the difference in how often the adversary says Real.' },
    { paper: BDJR, why: 'Why the real-or-zero form is a fair way to play the game: the paper relates real-or-random and left-or-right security with concrete bounds.' },
  ],
  'panel-kdm': [
    { paper: BRS, why: 'Definition 4.1: the KDM game, where the adversary names a fixed-length function g and the challenger encrypts g of the keys or that many zero bits. Section 4 notes that IND-CPA does not imply it.' },
    { paper: BHHO, why: 'Why the game is not academic: the introduction gives a backup system that encrypts a disk holding its own backup key, and a disk-encryption key that can land on the disk it encrypts.' },
  ],
  'panel-maul': [
    { paper: DDN, why: 'Defines non-malleability: from a ciphertext, an adversary should not be able to produce a ciphertext of a related message, beyond what it could do without seeing it.' },
    { paper: BDPR, why: 'Relates the notions for public-key encryption: non-malleability under chosen-plaintext attack implies indistinguishability, but not the other way round. The same gap exists for symmetric schemes, and AES-CTR falls into it here.' },
    { paper: BN, why: 'Authenticated encryption: ciphertext integrity together with chosen-plaintext security gives chosen-ciphertext security, which is why AES-GCM’s tag refuses the flipped ciphertext.' },
    { paper: GCMSPEC, why: 'The GCM authentication tag the flipped ciphertext fails, and the counter mode underneath it that would have accepted the flip on its own.' },
  ],
  'panel-limits': [
    { paper: BRS, why: 'KDM security defined for a vector of keys, of which cycles are a special case, and a KDM-secure scheme in the random-oracle model — neither built here.' },
    { paper: CL, why: 'Circular security, defined for an anonymous credential system in which encrypting a key cycle discourages users from sharing their keys.' },
    { paper: BHHO, why: 'The first public-key scheme proven circular-secure without random oracles, from Decision Diffie–Hellman, secure for affine functions of the keys. Named, not built.' },
    { paper: BHY, why: 'Selective-opening security: the adversary opens some ciphertexts, messages and coins, and must learn nothing more about the rest than a simulator would. Built from lossy encryption. Named, not built.' },
  ],
  challenge: [
    { paper: BRS, why: 'The game the Challenge plays: your program may ask for the encryption of the key itself, and recovers the key when the scheme lets it.' },
  ],
} as const;

/** The exhibit names that head each note in the Further reading list. */
export const EXHIBIT_LABELS: Readonly<Record<keyof typeof EXHIBIT_NOTES, string>> = {
  'panel-game': 'What a game is',
  'panel-envelope': 'The envelope',
  'panel-cpa': 'The chosen-plaintext game',
  'panel-kdm': 'The key-dependent game',
  'panel-maul': 'Flip a bit',
  'panel-limits': 'What is not here',
  challenge: 'Challenge',
};

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((key) => [key, paperFromList(key)])),
  exhibits: EXHIBIT_NOTES,
  labels: EXHIBIT_LABELS,
};

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card);
}

/** The papers the exhibits cite, each with its exhibit notes. */
export function readingSources() {
  return readingEntries(EXHIBIT_READING);
}
