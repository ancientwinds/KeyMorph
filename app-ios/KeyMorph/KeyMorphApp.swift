import SwiftUI

@main
struct KeyMorphApp: App {
    @StateObject private var cover = CaptureCover()
    private let directory = MailboxFiles.directory()

    var body: some Scene {
        WindowGroup {
            ConversationView(
                cover: cover,
                bodyText: "",
                mailbox: MailboxFiles.mailbox(in: directory),
                pin: MailboxFiles.pin(in: directory)
            )
            .onAppear { cover.start() }
        }
    }
}
