import SwiftUI
import UIKit

/// Message text sits in a secure field. Selection and the pasteboard are off.
/// The cipher on the wire is still the pad.
struct SecureBody: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextField {
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.text = text
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        field.isSecureTextEntry = true
        field.text = text
    }
}

struct ConversationView: View {
    @ObservedObject var cover: CaptureCover
    let bodyText: String
    let mailbox: MailboxSettings
    let pin: LocalPinStore

    var body: some View {
        ZStack {
            VStack {
                MailboxEditor(mailbox: mailbox, pin: pin)
                SecureBody(text: cover.hideText ? "" : bodyText)
                    .textSelection(.disabled)
            }
            if cover.hideText {
                Color.black.ignoresSafeArea()
            }
        }
    }
}

struct MailboxEditor: View {
    let mailbox: MailboxSettings
    let pin: LocalPinStore
    @State private var url = ""
    @State private var pinText = ""
    @State private var refused = false
    @State private var dial = ""

    var body: some View {
        VStack(alignment: .leading) {
            TextField("Mailbox", text: $url)
            SecureField("Pin carried in person", text: $pinText)
            Button("Save mailbox") {
                do {
                    _ = try mailbox.setServerUrl(url)
                } catch {
                    refused = true
                    return
                }
                if !pinText.isEmpty {
                    do {
                        try pin.setPin(pinText)
                    } catch {
                        refused = true
                        return
                    }
                }
                dial = (try? RelaySession.endpoint(mailbox: mailbox, pin: pin))?.0 ?? ""
                refused = false
            }
            if refused {
                Text("That mailbox address or pin was refused.")
            } else if !dial.isEmpty {
                Text(dial)
            }
        }
        .onAppear {
            if let saved = try? mailbox.load() {
                url = saved.canonical
            }
            dial = (try? RelaySession.endpoint(mailbox: mailbox, pin: pin))?.0 ?? ""
        }
    }
}

enum ShareGate {
    static func refusesPasteboard(_ bytes: [UInt8]) -> Bool {
        let _ = bytes
        return true
    }
}
