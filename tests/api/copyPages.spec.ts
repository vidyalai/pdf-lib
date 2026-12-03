import {
  PDFArray,
  PDFDict,
  PDFDocument,
  PDFName,
  PDFPageLeaf,
  PDFRef,
} from '../../src/index';

const Annots = PDFName.of('Annots');

/** Four pages, each with the same links: one to every page, and one to a URL */
const createLinkedDoc = async () => {
  const pdfDoc = await PDFDocument.create();
  const { context } = pdfDoc;
  const pages = [0, 1, 2, 3].map(() => pdfDoc.addPage());
  pages.forEach((page) => {
    page.drawText('content');
    const link = (entries: any) =>
      context.register(
        context.obj({
          Type: 'Annot',
          Subtype: 'Link',
          Rect: [0, 0, 9, 9],
          P: page.ref,
          ...entries,
        }),
      );
    const annots = pages.map(({ ref }, idx) =>
      // Both ways to write a link to a page
      idx % 2
        ? link({ Dest: [ref, 'Fit'] })
        : link({ A: { S: 'GoTo', D: [ref, 'Fit'] } }),
    );
    annots.push(link({ A: { S: 'URI' } }));
    page.node.set(Annots, context.register(context.obj(annots)));
  });
  return pdfDoc;
};

const countPageObjects = (pdfDoc: PDFDocument) =>
  pdfDoc.context
    .enumerateIndirectObjects()
    .filter(([, object]) => object instanceof PDFPageLeaf).length;

const getLinks = (pdfDoc: PDFDocument, pageIdx: number) => {
  const annots = pdfDoc.getPage(pageIdx).node.lookup(Annots, PDFArray);
  return annots.asArray().map((ref) => {
    const annot = pdfDoc.context.lookup(ref, PDFDict);
    const action = annot.lookupMaybe(PDFName.of('A'), PDFDict);
    const dest = (action?.get(PDFName.of('D')) ??
      annot.get(PDFName.of('Dest'))) as PDFArray | undefined;
    return {
      page: annot.get(PDFName.of('P')),
      target: dest?.get(0) as PDFRef | undefined,
    };
  });
};

describe(`copying pages that link to other pages`, () => {
  it(`keeps links between copied pages, and leaves other pages out`, async () => {
    const srcDoc = await PDFDocument.load(
      await (await createLinkedDoc()).save(),
    );
    const pdfDoc = await PDFDocument.create();
    // The first page links to the second one before it is copied
    const copied = await pdfDoc.copyPages(srcDoc, [1, 2]);
    copied.forEach((page) => pdfDoc.addPage(page));

    const loaded = await PDFDocument.load(await pdfDoc.save());
    expect(countPageObjects(loaded)).toBe(2);
    const [first, second] = loaded.getPages().map(({ ref }) => ref);
    expect(getLinks(loaded, 0)).toEqual([
      { page: first, target: first },
      { page: first, target: second },
      { page: first, target: undefined },
    ]);
    expect(getLinks(loaded, 1)).toEqual([
      { page: second, target: first },
      { page: second, target: second },
      { page: second, target: undefined },
    ]);

    // The source is left alone
    expect(getLinks(srcDoc, 0).length).toBe(5);
  });

  it(`can copy the same page twice`, async () => {
    const srcDoc = await createLinkedDoc();
    const pdfDoc = await PDFDocument.create();
    const [a, b] = await pdfDoc.copyPages(srcDoc, [0, 0]);
    expect(a.ref).not.toBe(b.ref);
    expect(a.node).not.toBe(b.node);
    expect(countPageObjects(pdfDoc)).toBe(2);
  });

  it(`does not bring along other pages when embedding a page`, async () => {
    const pdfDoc = await PDFDocument.create();
    await pdfDoc.embedPdf(await createLinkedDoc(), [1]);
    expect(countPageObjects(pdfDoc)).toBe(0);
  });
});
