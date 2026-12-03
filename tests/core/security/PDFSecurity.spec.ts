import fs from 'fs';
import {
  decodePDFRawStream,
  EncryptedPDFError,
  PDFArray,
  PDFDict,
  PDFDocument,
  PDFHexString,
  PDFName,
  PDFRawStream,
  PDFRef,
  PDFString,
} from '../../../src/index';

const PALETTE = 'ff0000 00ff00\n0000ff ffff00';
const PALETTE_BYTES = PDFHexString.of('ff000000ff000000ffffff00').asBytes();
const PIXELS = new Uint8Array([0, 1, 2, 3]);
const password = 'pässword';

const imageRef = PDFRef.of(500);
const dictRef = PDFRef.of(501, 1); // Never goes in an object stream

const createDoc = async () => {
  const pdfDoc = await PDFDocument.create();
  pdfDoc.addPage();
  pdfDoc.setTitle('Secret title');

  const { context } = pdfDoc;
  const image = context.stream(PIXELS, { Type: 'XObject', Subtype: 'Image' });
  image.dict.set(
    PDFName.of('ColorSpace'),
    context.obj([
      PDFName.of('Indexed'),
      PDFName.of('DeviceRGB'),
      3,
      PDFHexString.of(PALETTE),
    ]),
  );
  context.assign(imageRef, image);
  context.assign(
    dictRef,
    context.obj({ A: PDFString.of('visible \\(A\\)'), B: PDFString.of('') }),
  );
  return pdfDoc;
};

const expectIntact = (pdfDoc: PDFDocument) => {
  const { context } = pdfDoc;
  expect(pdfDoc.getTitle()).toBe('Secret title');

  const image = context.lookup(imageRef) as PDFRawStream;
  const colorSpace = image.dict.lookup(PDFName.of('ColorSpace'), PDFArray);
  const palette = colorSpace.lookup(3, PDFHexString);
  expect(palette.asBytes()).toEqual(PALETTE_BYTES);
  expect(decodePDFRawStream(image).decode()).toEqual(PIXELS);

  const dict = context.lookup(dictRef, PDFDict);
  const a = dict.get(PDFName.of('A')) as PDFHexString;
  const b = dict.get(PDFName.of('B')) as PDFHexString;
  expect(a.decodeText()).toBe('visible (A)');
  expect(b.decodeText()).toBe('');
};

describe(`PDFSecurity`, () => {
  for (const useObjectStreams of [true, false]) {
    for (const pdfVersion of [undefined, '1.7ext3']) {
      it(`round trips (useObjectStreams=${useObjectStreams}, pdfVersion=${pdfVersion})`, async () => {
        // AES-256 passwords are UTF-8, which loading only supports for ASCII
        const userPassword = pdfVersion ? 'password' : password;
        const pdfDoc = await createDoc();
        await pdfDoc.encrypt({ userPassword, pdfVersion });

        // Saving must not change the document, so a second save works too
        const first = await pdfDoc.save({ useObjectStreams });
        const second = await pdfDoc.save({ useObjectStreams });
        expectIntact(pdfDoc);

        for (const bytes of [first, second]) {
          expect(Buffer.from(bytes).includes('visible')).toBe(false);
          await expect(
            PDFDocument.load(bytes, { password: 'wrong' }),
          ).rejects.toThrow();
          expectIntact(
            await PDFDocument.load(bytes, { password: userPassword }),
          );
        }
      });
    }
  }

  it(`uses AES-128 whatever the version of the source document`, async () => {
    // PDF 1.3
    const source = fs.readFileSync('assets/pdfs/normal.pdf');
    const pdfDoc = await PDFDocument.load(source);
    await pdfDoc.encrypt({ userPassword: password });
    expect(pdfDoc.context.getSecurity()!.dictionary.V).toBe(4);

    const bytes = await pdfDoc.save();
    expect(Buffer.from(bytes.slice(0, 8)).toString()).toBe('%PDF-1.7');
    const loaded = await PDFDocument.load(bytes, { password });
    expect(loaded.getPageCount()).toBe(pdfDoc.getPageCount());
  });

  it(`never reuses an IV for strings of the same object`, async () => {
    const pdfDoc = await createDoc();
    await pdfDoc.encrypt({ userPassword: password });
    const encryptFn = pdfDoc.context.getSecurity()!.getEncryptFn(1, 0);
    const text = new Uint8Array(20);
    expect(encryptFn(text)).not.toEqual(encryptFn(text));
  });

  it(`opens RC4-40 documents, which have no Length entry`, async () => {
    const bytes = fs.readFileSync('assets/pdfs/encrypted_rc4_40.pdf');
    const pdfDoc = await PDFDocument.load(bytes, { password: 'pw' });
    expect(pdfDoc.getPageCount()).toBe(1);
  });

  for (const pdfVersion of [undefined, '1.7ext3']) {
    it(`opens documents that only have an owner password (${pdfVersion})`, async () => {
      const pdfDoc = await createDoc();
      await pdfDoc.encrypt({
        ownerPassword: 'owner',
        userPassword: '',
        pdfVersion,
      });
      const bytes = await pdfDoc.save();

      const loaded = await PDFDocument.load(bytes);
      expect(loaded.isEncrypted).toBe(false);
      expectIntact(loaded);

      const ignored = await PDFDocument.load(bytes, { ignoreEncryption: true });
      expect(ignored.isEncrypted).toBe(true);
    });
  }

  it(`still refuses documents that need a password`, async () => {
    const pdfDoc = await createDoc();
    await pdfDoc.encrypt({ userPassword: password });
    const bytes = await pdfDoc.save();
    await expect(PDFDocument.load(bytes)).rejects.toThrow(
      new EncryptedPDFError(),
    );
  });
});
