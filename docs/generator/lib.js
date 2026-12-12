// Small helper layer over docx-js used by both SHIELD documents.
const fs = require("fs");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, Table, TableRow, TableCell,
  WidthType, ShadingType, AlignmentType, ImageRun, LevelFormat, PageBreak,
  TableOfContents, Footer, PageNumber, BorderStyle,
} = require("docx");

const FONT = "Calibri";
const PAGE_W = 11906, MARGIN = 1134;            // A4, 2 cm margins
const CONTENT_W = PAGE_W - 2 * MARGIN;          // 9638 DXA

function runs(text, base = {}) {
  // **bold** and `code` inline markup
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(new TextRun({ text: text.slice(last, m.index), ...base }));
    const t = m[0];
    if (t.startsWith("**")) out.push(new TextRun({ text: t.slice(2, -2), bold: true, ...base }));
    else out.push(new TextRun({ text: t.slice(1, -1), font: "Consolas", size: 19, ...base }));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(new TextRun({ text: text.slice(last), ...base }));
  return out;
}

const H1 = t => new Paragraph({ heading: HeadingLevel.HEADING_1, children: [new TextRun(t)] });
const H2 = t => new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(t)] });
const H3 = t => new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(t)] });
const P = (t, opts = {}) => new Paragraph({ children: runs(t), spacing: { after: 120 }, ...opts });
const Note = t => new Paragraph({ children: runs(t, { italics: true, color: "555555" }), spacing: { after: 120 } });
const B = (t, level = 0) => new Paragraph({ children: runs(t), numbering: { reference: "bullets", level }, spacing: { after: 60 } });
const N = (t, ref = "num1") => new Paragraph({ children: runs(t), numbering: { reference: ref, level: 0 }, spacing: { after: 60 } });
const Code = lines => lines.map((l, i) => new Paragraph({
  children: [new TextRun({ text: l || " ", font: "Consolas", size: 18 })],
  shading: { type: ShadingType.CLEAR, fill: "F3F3F3", color: "auto" },
  spacing: { after: i === lines.length - 1 ? 160 : 0 },
  indent: { left: 200 },
}));
const Break = () => new Paragraph({ children: [new PageBreak()] });

function Tbl(header, rows, widths, opts = {}) {
  const total = widths.reduce((a, b) => a + b, 0);
  const scale = CONTENT_W / total;
  const w = widths.map(x => Math.floor(x * scale));
  w[w.length - 1] += CONTENT_W - w.reduce((a, b) => a + b, 0);
  const border = { style: BorderStyle.SINGLE, size: 4, color: "BFBFBF" };
  const borders = { top: border, bottom: border, left: border, right: border };
  const cell = (t, i, head, hl) => new TableCell({
    width: { size: w[i], type: WidthType.DXA },
    borders,
    shading: head ? { type: ShadingType.CLEAR, fill: "1F4E79", color: "auto" }
      : hl ? { type: ShadingType.CLEAR, fill: "E8F1FB", color: "auto" } : undefined,
    margins: { top: 50, bottom: 50, left: 90, right: 90 },
    children: [new Paragraph({
      alignment: i > 0 && opts.numeric ? AlignmentType.RIGHT : AlignmentType.LEFT,
      children: runs(String(t), head ? { bold: true, color: "FFFFFF", size: 19 } : { size: 19, bold: !!hl && opts.boldHl }),
    })],
  });
  const hlRows = new Set(opts.highlight || []);
  return new Table({
    width: { size: CONTENT_W, type: WidthType.DXA },
    columnWidths: w,
    rows: [new TableRow({ tableHeader: true, children: header.map((h, i) => cell(h, i, true)) }),
      ...rows.map((r, k) => new TableRow({ children: r.map((c, i) => cell(c, i, false, hlRows.has(k))) }))],
  });
}

function Img(path, widthPx = 620, caption) {
  const buf = fs.readFileSync(path);
  // PNG size from IHDR
  const pw = buf.readUInt32BE(16), ph = buf.readUInt32BE(20);
  const h = Math.round(widthPx * ph / pw);
  const out = [new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 60 },
    children: [new ImageRun({ type: "png", data: buf, transformation: { width: widthPx, height: h } })] })];
  if (caption) out.push(new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 200 },
    children: runs(caption, { italics: true, size: 19, color: "444444" }) }));
  return out;
}

const Cap = t => new Paragraph({ spacing: { before: 80, after: 200 }, children: runs(t, { italics: true, size: 19, color: "444444" }) });

function build(title, subtitle, children, outPath) {
  const doc = new Document({
    creator: "SHIELD project",
    title,
    styles: {
      default: { document: { run: { font: FONT, size: 22 } } },
      paragraphStyles: [
        { id: "Title", name: "Title", basedOn: "Normal", run: { font: FONT, size: 48, bold: true, color: "1F4E79" },
          paragraph: { spacing: { before: 0, after: 120 }, keepNext: true } },
        { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
          run: { font: FONT, size: 32, bold: true, color: "1F4E79" },
          paragraph: { spacing: { before: 360, after: 160 }, keepNext: true, outlineLevel: 0 } },
        { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
          run: { font: FONT, size: 27, bold: true, color: "2E75B6" },
          paragraph: { spacing: { before: 260, after: 120 }, keepNext: true, outlineLevel: 1 } },
        { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
          run: { font: FONT, size: 23, bold: true, color: "333333" },
          paragraph: { spacing: { before: 200, after: 80 }, keepNext: true, outlineLevel: 2 } },
      ],
    },
    numbering: { config: [
      { reference: "bullets", levels: [
        { level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
          style: { paragraph: { indent: { left: 540, hanging: 270 } } } },
        { level: 1, format: LevelFormat.BULLET, text: "◦", alignment: AlignmentType.LEFT,
          style: { paragraph: { indent: { left: 1000, hanging: 270 } } } }] },
      ...["num1", "num2", "num3", "num4", "num5", "num6", "num7", "num8"].map(r => ({ reference: r, levels: [
        { level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
          style: { paragraph: { indent: { left: 540, hanging: 300 } } } }] })),
    ] },
    sections: [{
      properties: { page: { size: { width: PAGE_W, height: 16838 },
        margin: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN } } },
      footers: { default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], size: 18, color: "777777" })] })] }) },
      children: [
        new Paragraph({ style: "Title", children: [new TextRun(title)] }),
        new Paragraph({ spacing: { after: 240 }, children: runs(subtitle, { color: "555555", size: 24 }) }),
        new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-2" }),
        Break(),
        ...children,
      ],
    }],
  });
  return Packer.toBuffer(doc).then(b => { fs.writeFileSync(outPath, b); console.log("wrote", outPath); });
}

module.exports = { H1, H2, H3, P, Note, B, N, Code, Tbl, Img, Cap, Break, build, CONTENT_W };
