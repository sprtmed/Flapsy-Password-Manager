import Foundation

/// CSV is a plaintext transfer, not a complete backup. New exports identify
/// their escaping convention so genuine leading apostrophes survive a round trip.
enum FlapsyCSV {
    static let legacyColumns = [
        "type", "name", "url", "username", "password", "totp_secret", "cardholder", "card_number",
        "expiry", "cvv", "notes", "category", "favorite", "created", "modified"
    ]
    static let columns = legacyColumns + ["card_type", "flapsy_csv_version"]

    private static func needsPrefix(_ text: String) -> Bool {
        guard let first = text.first else { return false }
        if first == "'" || first == "\t" || first.isNewline { return true }
        guard let visible = text.first(where: { !$0.isWhitespace }) else { return false }
        return "=+\\-@|＝＋－＠".contains(visible)
    }

    /// Formula mitigations vary across spreadsheet programs. Keep the warning
    /// in the UI and never advise opening a vault export as a spreadsheet.
    private static func encodeField(_ value: String) -> String {
        let field = needsPrefix(value) ? "'" + value : value
        return "\"" + field.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    private static func decodeField(_ field: String) -> String {
        guard field.first == "'" else { return field }
        let raw = String(field.dropFirst())
        return needsPrefix(raw) ? raw : field
    }

    static func encode(items: [VaultItem], notes: [Note]) -> Data {
        let dates = ISO8601DateFormatter()
        var csv = columns.joined(separator: ",") + "\r\n"
        func append(_ fields: [String]) {
            csv += fields.map(encodeField).joined(separator: ",") + "\r\n"
        }
        for item in items {
            let text = item.noteText ?? item.loginNotes ?? item.cardNotes ?? ""
            append([item.type.rawValue, item.name, item.url ?? "", item.username ?? "", item.password ?? "",
                    item.totpSecret ?? "", item.cardHolder ?? "", item.cardNumber ?? "", item.expiry ?? "",
                    item.cvv ?? "", text, item.category, item.isFavorite ? "1" : "0",
                    dates.string(from: item.createdAt), dates.string(from: item.modifiedAt), item.cardType ?? "", "1"])
        }
        for note in notes {
            append([ItemType.note.rawValue, note.displayTitle, "", "", "", "", "", "", "", "", note.body,
                    note.tag ?? "", note.isFavorite ? "1" : "0", dates.string(from: note.createdAt),
                    dates.string(from: note.modifiedAt), "", "1"])
        }
        return Data(csv.utf8)
    }

    static func decode(_ rows: ArraySlice<[String]>, headers: [String]) throws -> ImportService.ImportResult {
        let dates = ISO8601DateFormatter()
        var result = ImportService.ImportResult(format: .flapsyCSV)
        let versioned = headers == columns
        guard versioned || headers == legacyColumns else {
            throw ImportService.ImportError.unsupportedFormat
        }
        for row in rows where !row.allSatisfy(\.isEmpty) {
            guard row.count == headers.count, !versioned || row.last == "1",
                  let kind = ItemType(rawValue: row[0]) else {
                throw ImportService.ImportError.parseError("Incomplete or unsupported Flapsy CSV row.")
            }
            // Recognize only our exact schema. Never strip apostrophes from
            // third-party exports or from unversioned, ambiguous old files.
            let fields = versioned ? row.map(decodeField) : row
            let values = Dictionary(uniqueKeysWithValues: zip(headers, fields))
            let name = values["name"] ?? ""
            let category = values["category"] ?? ""
            let body = values["notes"] ?? ""
            let created = values["created"].flatMap(dates.date(from:)) ?? Date()
            let modified = values["modified"].flatMap(dates.date(from:)) ?? created
            let favorite = values["favorite"] == "1"
            var item: VaultItem
            switch kind {
            case .login:
                let totp = values["totp_secret"] ?? ""
                item = .newLogin(name: name, url: values["url"] ?? "", username: values["username"] ?? "",
                                 password: values["password"] ?? "", category: category,
                                 totpSecret: totp.isEmpty ? nil : totp, loginNotes: body.isEmpty ? nil : body)
            case .card:
                item = .newCard(name: name, cardType: values["card_type"] ?? "",
                                cardHolder: values["cardholder"] ?? "", cardNumber: values["card_number"] ?? "",
                                expiry: values["expiry"] ?? "", cvv: values["cvv"] ?? "",
                                cardNotes: body, category: category)
            case .note:
                result.appNotes.append(Note(body: body.isEmpty ? name : body, isFavorite: favorite,
                                            tag: category.isEmpty ? nil : category,
                                            createdAt: created, modifiedAt: modified))
                continue
            }
            item.isFavorite = favorite
            item.createdAt = created
            item.modifiedAt = modified
            result.items.append(item)
        }
        return result
    }
}
