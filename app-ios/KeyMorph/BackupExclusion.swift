import Foundation

enum BackupExclusion {
    /// Call this before the database file is created.
    static func excludeStoreDirectory(_ url: URL) throws {
        var target = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try target.setResourceValues(values)
    }
}
