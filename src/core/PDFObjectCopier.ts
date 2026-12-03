import PDFArray from './objects/PDFArray';
import PDFDict from './objects/PDFDict';
import PDFName from './objects/PDFName';
import PDFNull from './objects/PDFNull';
import PDFObject from './objects/PDFObject';
import PDFRef from './objects/PDFRef';
import PDFStream from './objects/PDFStream';
import PDFContext from './PDFContext';
import PDFPageLeaf from './structures/PDFPageLeaf';

/**
 * PDFObjectCopier copies PDFObjects from a src context to a dest context.
 * The primary use case for this is to copy pages between PDFs.
 *
 * _Copying_ an object with a PDFObjectCopier is different from _cloning_ an
 * object with its [[PDFObject.clone]] method:
 *
 * ```
 *   const src: PDFContext = ...
 *   const dest: PDFContext = ...
 *   const originalObject: PDFObject = ...
 *   const copiedObject = PDFObjectCopier.for(src, dest).copy(originalObject);
 *   const clonedObject = originalObject.clone();
 * ```
 *
 * Copying an object is equivalent to cloning it and then copying over any other
 * objects that it references. Note that only dictionaries, arrays, and streams
 * (or structures build from them) can contain indirect references to other
 * objects. Copying a PDFObject that is not a dictionary, array, or stream is
 * supported, but is equivalent to cloning it.
 *
 * Pages can reference other pages, for example through links. By default those
 * pages are copied too. Pass `pageRefs`, a map from the src ref to the dest ref
 * of each page being copied, to leave all other pages out: references to them
 * become null, and links to them are removed.
 */
class PDFObjectCopier {
  static for = (
    src: PDFContext,
    dest: PDFContext,
    pageRefs?: Map<PDFRef, PDFRef>,
  ) => new PDFObjectCopier(src, dest, pageRefs);

  private readonly src: PDFContext;
  private readonly dest: PDFContext;
  private readonly pageRefs?: Map<PDFRef, PDFRef>;
  private readonly traversedObjects = new Map<PDFObject, PDFObject>();

  private constructor(
    src: PDFContext,
    dest: PDFContext,
    pageRefs?: Map<PDFRef, PDFRef>,
  ) {
    this.src = src;
    this.dest = dest;
    this.pageRefs = pageRefs;
  }

  // prettier-ignore
  copy = <T extends PDFObject>(object: T): T => (
      object instanceof PDFPageLeaf ? this.copyPDFPage(object)
    : object instanceof PDFDict     ? this.copyPDFDict(object)
    : object instanceof PDFArray    ? this.copyPDFArray(object)
    : object instanceof PDFStream   ? this.copyPDFStream(object)
    : object instanceof PDFRef      ? this.copyPDFIndirectObject(object)
    : object.clone()
  ) as T;

  private copyPDFPage = (originalPage: PDFPageLeaf): PDFPageLeaf => {
    const clonedPage = originalPage.clone();

    // Move any entries that the originalPage is inheriting from its parent
    // tree nodes directly into originalPage so they are preserved during
    // the copy.
    const { InheritableEntries } = PDFPageLeaf;
    for (let idx = 0, len = InheritableEntries.length; idx < len; idx++) {
      const key = PDFName.of(InheritableEntries[idx]);
      const value = clonedPage.getInheritableAttribute(key)!;
      if (!clonedPage.get(key) && value) clonedPage.set(key, value);
    }

    // Remove the parent reference to prevent the whole donor document's page
    // tree from being copied when we only need a single page.
    clonedPage.delete(PDFName.of('Parent'));

    const annots = this.src.lookup(clonedPage.get(PDFName.of('Annots')));
    if (this.pageRefs && annots instanceof PDFArray) {
      const kept = annots.asArray().filter((a) => !this.linksToOmittedPage(a));
      clonedPage.set(PDFName.of('Annots'), this.src.obj(kept));
    }

    return this.copyPDFDict(clonedPage) as PDFPageLeaf;
  };

  private copyPDFDict = (originalDict: PDFDict): PDFDict => {
    if (this.traversedObjects.has(originalDict)) {
      return this.traversedObjects.get(originalDict) as PDFDict;
    }

    const clonedDict = originalDict.clone(this.dest);
    this.traversedObjects.set(originalDict, clonedDict);

    const entries = originalDict.entries();

    for (let idx = 0, len = entries.length; idx < len; idx++) {
      const [key, value] = entries[idx];
      clonedDict.set(key, this.copy(value));
    }

    return clonedDict;
  };

  private copyPDFArray = (originalArray: PDFArray): PDFArray => {
    if (this.traversedObjects.has(originalArray)) {
      return this.traversedObjects.get(originalArray) as PDFArray;
    }

    const clonedArray = originalArray.clone(this.dest);
    this.traversedObjects.set(originalArray, clonedArray);

    for (let idx = 0, len = originalArray.size(); idx < len; idx++) {
      const value = originalArray.get(idx);
      clonedArray.set(idx, this.copy(value));
    }

    return clonedArray;
  };

  private copyPDFStream = (originalStream: PDFStream): PDFStream => {
    if (this.traversedObjects.has(originalStream)) {
      return this.traversedObjects.get(originalStream) as PDFStream;
    }

    const clonedStream = originalStream.clone(this.dest);
    this.traversedObjects.set(originalStream, clonedStream);

    const entries = originalStream.dict.entries();
    for (let idx = 0, len = entries.length; idx < len; idx++) {
      const [key, value] = entries[idx];
      clonedStream.dict.set(key, this.copy(value));
    }

    return clonedStream;
  };

  private isOmittedPage = (object?: PDFObject): boolean =>
    !!this.pageRefs &&
    object instanceof PDFRef &&
    !this.pageRefs.has(object) &&
    this.src.lookup(object) instanceof PDFPageLeaf;

  private linksToOmittedPage = (object: PDFObject): boolean => {
    const annot = this.src.lookup(object);
    if (!(annot instanceof PDFDict)) return false;
    if (annot.lookup(PDFName.of('Subtype')) !== PDFName.of('Link'))
      return false;

    const action = annot.lookup(PDFName.of('A'));
    const dest =
      action instanceof PDFDict
        ? action.lookup(PDFName.of('D'))
        : annot.lookup(PDFName.of('Dest'));
    return (
      dest instanceof PDFArray &&
      dest.size() > 0 &&
      this.isOmittedPage(dest.get(0))
    );
  };

  private copyPDFIndirectObject = (ref: PDFRef): PDFRef | typeof PDFNull => {
    const pageRef = this.pageRefs?.get(ref);
    if (pageRef) return pageRef;
    if (this.isOmittedPage(ref)) return PDFNull;

    const alreadyMapped = this.traversedObjects.has(ref);

    if (!alreadyMapped) {
      const newRef = this.dest.nextRef();
      this.traversedObjects.set(ref, newRef);

      const dereferencedValue = this.src.lookup(ref);
      if (dereferencedValue) {
        const cloned = this.copy(dereferencedValue);
        this.dest.assign(newRef, cloned);
      }
    }

    return this.traversedObjects.get(ref) as PDFRef;
  };
}

export default PDFObjectCopier;
