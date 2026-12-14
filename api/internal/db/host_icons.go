package db

import "database/sql"

// CustomHostIcon is fetched only by the authenticated image endpoint.
func CustomHostIcon(db *sql.DB, id string) ([]byte, error) {
	var p []byte
	err := db.QueryRow(`SELECT icon_png FROM hosts WHERE id=? AND length(icon_png)>0`, id).Scan(&p)
	return p, err
}

// SaveCustomHostIcon only changes the image; nil clears it. A host deletion
// also removes its icon, including when rolling back to an older app version.
func SaveCustomHostIcon(db *sql.DB, id string, p []byte) error {
	var value any
	if len(p) > 0 {
		value = p
	}
	return checkSetupUpdate(db.Exec(`UPDATE hosts SET icon_png=? WHERE id=?`, value, id))
}
