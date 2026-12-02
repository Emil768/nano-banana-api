import ExcelJS from "exceljs";
import JSZip from "jszip";

const MAX_ROWS = 300;
const MAX_COLUMNS = 50;
const MAX_TEXT = 50_000;
const functions = /\b(?:SUM|AVERAGE|MIN|MAX|COUNT|COUNTA|ROUND|IF|IFERROR|ABS|AND|OR|NOT)\s*(?=\()/gi;
const references = /\$?[A-Z]{1,3}\$?[1-9]\d{0,6}\b(?!\s*\()/gi;

function cellValue(value) {
  if (value == null || ["string", "boolean", "number"].includes(typeof value)) return value;
  const formula = typeof value.formula === "string" && value.formula.replace(/^=/, "").trim();
  // Разрешаем локальные ссылки и обычные вычисления. Внешние ссылки, DDE и сетевые функции исключены.
  if (!formula || formula.length > 256 || !/^[A-Z0-9$\s+*/^%().,:=<>-]+$/i.test(formula) ||
      /[A-Z$]/i.test(formula.replace(functions, "").replace(references, ""))) {
    throw new Error("Используй арифметику, ссылки на ячейки текущего листа или обычные функции вроде SUM и IF.");
  }
  return { formula };
}

async function spreadsheet(rows, sheetName) {
  if (!Array.isArray(rows) || !rows.length || rows.length > MAX_ROWS ||
      rows.some((row) => !Array.isArray(row) || row.length > MAX_COLUMNS) ||
      !rows.some((row) => row.some((value) => value != null && value !== ""))) {
    throw new Error("Нужна таблица до 300 строк и 50 столбцов с данными.");
  }
  const book = new ExcelJS.Workbook();
  book.calcProperties.fullCalcOnLoad = true;
  const name = String(sheetName || "Таблица").replace(/[\\/?*\[\]:\u0000-\u001f]/g, " ").trim().slice(0, 31).replace(/^'+|'+$/g, "");
  const sheet = book.addWorksheet(!name || /^history$/i.test(name) ? "Таблица" : name);
  sheet.addRows(rows.map((row) => row.map(cellValue)));
  sheet.eachRow((row) => {
    row.font = { name: "Arial", bold: row.number === 1 };
    row.eachCell((cell, index) => {
      const column = sheet.getColumn(index);
      column.width = Math.max(column.width || 12, Math.min(48, cell.text.length + 3));
    });
  });
  sheet.views = [{ state: "frozen", ySplit: 1 }];
  return Buffer.from(await book.xlsx.writeBuffer());
}

function xmlText(value) {
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g, "")
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

async function document(text, title) {
  if (typeof text !== "string" || !text.trim() || text.length > MAX_TEXT) {
    throw new Error("Нужен текст документа до 50 000 символов.");
  }
  const zip = new JSZip();
  zip.file("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>');
  zip.file("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>', { createFolders: false });
  const paragraph = (line, heading = false) =>
    `<w:p><w:pPr><w:spacing w:after="${heading ? 240 : 100}"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/>${heading ? '<w:b/><w:sz w:val="36"/>' : '<w:sz w:val="22"/>'}</w:rPr><w:t xml:space="preserve">${xmlText(line)}</w:t></w:r></w:p>`;
  const body = text.split(/\r?\n/).map((line) => paragraph(line)).join("");
  zip.file("word/document.xml", `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>${title ? paragraph(title, true) : ""}${body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr></w:body></w:document>`, { createFolders: false });
  return zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
}

export async function createAssistantFile(args) {
  const { format, rows, sheet_name, text, title } = args || {};
  if (!["xlsx", "docx"].includes(format)) throw new Error("Выбери формат xlsx или docx.");
  const filename = String(args.filename || "").trim();
  const base = filename.replace(/\.(?:xlsx|docx)$/i, "");
  if (/\.(?:pptx?|ppxt|pdf)$/i.test(base)) {
    throw new Error("Создание презентаций и PDF пока недоступно. Могу подготовить содержание в чате.");
  }
  const safeName = base
    .replace(/[/\\:*?"<>|\u0000-\u001f\u007f]/g, "_").trim().slice(0, 100);
  const buffer = format === "xlsx"
    ? await spreadsheet(rows, sheet_name)
    : await document(text, typeof title === "string" ? title.slice(0, 200) : "");
  return { name: `${safeName || (format === "xlsx" ? "Таблица" : "Документ")}.${format}`, buffer };
}
