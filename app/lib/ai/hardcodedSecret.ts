// One value an analyzer reports as a hardcoded credential: where its key and
// its value start in `text`. A null key means that `text` contains something
// with a credential's own shape (an AWS access key, a private key).
export type HardcodedSecret =
  | { text: string; keyIndex: number; valueIndex: number }
  | { text: string; keyIndex: null };
