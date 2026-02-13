const initSqlJs = require('sql.js');
const path = require('path');
const fs = require('fs');

// Create data directory if it doesn't exist
const dataDir = path.join(__dirname, '..', 'data');
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
}

const dbPath = path.join(dataDir, 'intrusion_detection.db');

let db = null;

// Initialize database
async function initDatabase() {
    const SQL = await initSqlJs();

    try {
        // Load existing database or create new one
        if (fs.existsSync(dbPath)) {
            const buffer = fs.readFileSync(dbPath);
            db = new SQL.Database(buffer);
            console.log('✅ SQLite database loaded successfully');
        } else {
            db = new SQL.Database();
            console.log('📋 Creating new database...');

            // Initialize schema
            const schemaPath = path.join(__dirname, '..', 'database', 'schema.sql');
            const schema = fs.readFileSync(schemaPath, 'utf8');

            // Execute schema
            db.exec(schema);

            // Save database
            saveDatabase();
            console.log('✅ Database schema initialized successfully');
        }

        console.log(`📁 Database location: ${dbPath}`);

        // Enable foreign keys
        db.run('PRAGMA foreign_keys = ON');

    } catch (error) {
        console.error('❌ Database initialization failed:', error);
        process.exit(1);
    }
}

// Save database to file
function saveDatabase() {
    if (db) {
        const data = db.export();
        const buffer = Buffer.from(data);
        fs.writeFileSync(dbPath, buffer);
    }
}

// Helper function to run queries
function query(sql, params = []) {
    try {
        if (sql.trim().toUpperCase().startsWith('SELECT')) {
            const stmt = db.prepare(sql);
            stmt.bind(params);
            const results = [];
            while (stmt.step()) {
                results.push(stmt.getAsObject());
            }
            stmt.free();
            return results;
        } else {
            db.run(sql, params);
            saveDatabase(); // Save after write operations
            return {
                affectedRows: db.getRowsModified(),
                insertId: db.exec('SELECT last_insert_rowid() as id')[0]?.values[0]?.[0]
            };
        }
    } catch (error) {
        console.error('Query error:', error);
        throw error;
    }
}

// Helper function to get a single row
function queryOne(sql, params = []) {
    try {
        const stmt = db.prepare(sql);
        stmt.bind(params);
        const result = stmt.step() ? stmt.getAsObject() : null;
        stmt.free();
        return result;
    } catch (error) {
        console.error('Query error:', error);
        throw error;
    }
}

// Helper function to prepare statements
function prepare(sql) {
    return {
        run: (...params) => {
            db.run(sql, params);
            saveDatabase();
            return {
                changes: db.getRowsModified(),
                lastInsertRowid: db.exec('SELECT last_insert_rowid() as id')[0]?.values[0]?.[0]
            };
        },
        get: (...params) => {
            const stmt = db.prepare(sql);
            stmt.bind(params);
            const result = stmt.step() ? stmt.getAsObject() : null;
            stmt.free();
            return result;
        },
        all: (...params) => {
            const stmt = db.prepare(sql);
            stmt.bind(params);
            const results = [];
            while (stmt.step()) {
                results.push(stmt.getAsObject());
            }
            stmt.free();
            return results;
        }
    };
}

// Export database object with helper methods
module.exports = {
    initDatabase,
    get db() { return { prepare, exec: (sql) => { db.exec(sql); saveDatabase(); } }; },
    query,
    queryOne,
    saveDatabase
};
