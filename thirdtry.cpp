#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <numeric>
#include <iomanip>
#include <stdexcept>
#include <cstdint>
#include <sys/stat.h>
#include <windows.h>

using namespace std;


// ╔══════════════════════════════════════════════════════════════╗
// ║                      CIPHERENGINE                          ║
// ║  Layer 1 : file content  XOR  password                     ║
// ║  Layer 2 : password      XOR  encryption key               ║
// ╚══════════════════════════════════════════════════════════════╝

class CipherEngine {
public:

    // ── Key Derivation ─────────────────────────────────────────
    // RC4-inspired keystream generator.
    static vector<uint8_t> deriveKey(const string& key, size_t length) {
        if (key.empty()) throw runtime_error("Key cannot be empty.");

        vector<uint8_t> S(256);
        iota(S.begin(), S.end(), 0);

        size_t j = 0;
        for (size_t i = 0; i < 256; i++) {
            j = (j + S[i] + (uint8_t)key[i % key.size()]) % 256;
            swap(S[i], S[j]);
        }

        vector<uint8_t> out(length);
        size_t x = 0, y = 0;
        for (size_t k = 0; k < length; k++) {
            x = (x + 1) % 256;
            y = (y + S[x]) % 256;
            swap(S[x], S[y]);
            out[k] = S[(S[x] + S[y]) % 256];
        }
        return out;
    }

    // ── Layer 1 : File Encryption ──────────────────────────────
    // FIX: Empty file check removed — empty files can be encrypted too
    static vector<uint8_t> encryptFile(const vector<uint8_t>& data,
                                        const string& password) {
        if (password.empty()) throw runtime_error("Password cannot be empty.");

        if (data.empty()) return data;   // empty file → return as-is

        vector<uint8_t> key = deriveKey(password, data.size());
        vector<uint8_t> out(data.size());
        for (size_t i = 0; i < data.size(); i++)
            out[i] = data[i] ^ key[i];
        return out;
    }

    static vector<uint8_t> decryptFile(const vector<uint8_t>& data,
                                        const string& password) {
        return encryptFile(data, password);
    }

    // ── Layer 2 : Password Encryption ──────────────────────────
    static string encryptPassword(const string& password,
                                   const string& encKey) {
        if (password.empty()) throw runtime_error("Password cannot be empty.");
        if (encKey.empty())   throw runtime_error("Encryption key cannot be empty.");

        vector<uint8_t> pBytes(password.begin(), password.end());
        vector<uint8_t> key = deriveKey(encKey, pBytes.size());

        vector<uint8_t> cipher(pBytes.size());
        for (size_t i = 0; i < pBytes.size(); i++)
            cipher[i] = pBytes[i] ^ key[i];

        return toHex(cipher);
    }

    static string decryptPassword(const string& cipherHex,
                                   const string& encKey) {
        if (cipherHex.empty()) throw runtime_error("Cipher text cannot be empty.");
        if (encKey.empty())    throw runtime_error("Encryption key cannot be empty.");

        vector<uint8_t> cipher = fromHex(cipherHex);
        vector<uint8_t> key    = deriveKey(encKey, cipher.size());

        string out(cipher.size(), '\0');
        for (size_t i = 0; i < cipher.size(); i++)
            out[i] = (char)(cipher[i] ^ key[i]);
        return out;
    }

private:
    static string toHex(const vector<uint8_t>& bytes) {
        ostringstream oss;
        for (uint8_t b : bytes)
            oss << hex << setw(2) << setfill('0') << (int)b;
        return oss.str();
    }

    static vector<uint8_t> fromHex(const string& hex) {
        if (hex.size() % 2 != 0)
            throw runtime_error("Invalid hex string.");
        vector<uint8_t> out(hex.size() / 2);
        for (size_t i = 0; i < out.size(); i++)
            out[i] = (uint8_t)stoi(hex.substr(i * 2, 2), nullptr, 16);
        return out;
    }
};


// ╔══════════════════════════════════════════════════════════════╗
// ║                       FILEMANAGER                          ║
// ╚══════════════════════════════════════════════════════════════╝

class FileManager {
public:
    static bool fileExists(const string& path) {
        struct stat s {};
        return stat(path.c_str(), &s) == 0;
    }

    static vector<uint8_t> readFile(const string& path) {
        ifstream file(path, ios::binary);
        if (!file.is_open())
            throw runtime_error("Cannot open file: " + path);
        return vector<uint8_t>(
            istreambuf_iterator<char>(file),
            istreambuf_iterator<char>()
        );
    }

    static bool writeFile(const string& path, const vector<uint8_t>& data) {
        ofstream file(path, ios::binary | ios::trunc);
        if (!file.is_open()) return false;
        file.write(reinterpret_cast<const char*>(data.data()), data.size());
        return file.good();
    }
};


// ╔══════════════════════════════════════════════════════════════╗
// ║                    DATABASEHANDLER                         ║
// ║                                                            ║
// ║  FIX: State tracking added                                 ║
// ║  Format — one line per record:                             ║
// ║    filePath|encryptedPasswordHex|state                     ║
// ║                                                            ║
// ║  state: 1 = encrypted, 0 = decrypted                       ║
// ║                                                            ║
// ║  Example:                                                  ║
// ║    C:/docs/notes.txt|a3f9c2e17b44...|1                     ║
// ╚══════════════════════════════════════════════════════════════╝

// FIX: Record struct to hold password + encryption state
struct Record {
    string encryptedPassword;
    bool   encrypted;          // true = file is currently encrypted on disk
};

class DatabaseHandler {
public:
    explicit DatabaseHandler(const string& dbPath)
        : dbPath_(dbPath) {}

    void setPath(const string& dbPath) {
        dbPath_ = dbPath;
    }

    void load() {
        ifstream file(dbPath_);
        if (!file.is_open()) return;

        string line;
        while (getline(file, line)) {
            if (line.empty()) continue;
            if (!line.empty() && line.back() == '\r') line.pop_back();

            // FIX: parse three fields now
            size_t sep1 = line.find('|');
            if (sep1 == string::npos) continue;

            size_t sep2 = line.find('|', sep1 + 1);
            if (sep2 == string::npos) continue;

            string filePath = line.substr(0, sep1);
            string encPass  = line.substr(sep1 + 1, sep2 - sep1 - 1);
            bool   state    = (line.substr(sep2 + 1) == "1");

            records_[filePath] = { encPass, state };
        }
    }

    void save() {
        ofstream file(dbPath_, ios::trunc);
        if (!file.is_open()) {
            cerr << "  [DB ERROR] Cannot write to: " << dbPath_ << "\n";
            return;
        }
        // FIX: write state field as well
        for (auto& entry : records_)
            file << entry.first
                 << "|"
                 << entry.second.encryptedPassword
                 << "|"
                 << (entry.second.encrypted ? 1 : 0)
                 << "\n";
    }

    void addRecord(const string& filePath, const string& encryptedPassword) {
        records_[filePath] = { encryptedPassword, true };   // newly added = encrypted
    }

    bool getRecord(const string& filePath, string& encryptedPassword) const {
        auto it = records_.find(filePath);
        if (it == records_.end()) return false;
        encryptedPassword = it->second.encryptedPassword;
        return true;
    }

    bool hasRecord(const string& filePath) const {
        return records_.count(filePath) > 0;
    }

    // FIX: state getters / setters
    bool isEncrypted(const string& filePath) const {
        auto it = records_.find(filePath);
        if (it == records_.end()) return false;
        return it->second.encrypted;
    }

    void setState(const string& filePath, bool encrypted) {
        auto it = records_.find(filePath);
        if (it != records_.end())
            it->second.encrypted = encrypted;
    }

    // FIX: remove stale records when a file is deleted
    void removeRecord(const string& filePath) {
        records_.erase(filePath);
    }

private:
    string             dbPath_;
    map<string, Record> records_;
};


// ╔══════════════════════════════════════════════════════════════╗
// ║                    GLOBAL INSTANCES                        ║
// ╚══════════════════════════════════════════════════════════════╝

DatabaseHandler db("");


// ╔══════════════════════════════════════════════════════════════╗
// ║                     HELPER FUNCTIONS                       ║
// ╚══════════════════════════════════════════════════════════════╝

// Opens Windows native file picker dialog
// Returns selected file path, or empty string if user cancelled
string openFileDialog() {
    char filePath[MAX_PATH] = "";

    OPENFILENAMEA ofn;
    ZeroMemory(&ofn, sizeof(ofn));
    ofn.lStructSize     = sizeof(ofn);
    ofn.hwndOwner       = NULL;
    ofn.lpstrFile       = filePath;
    ofn.nMaxFile        = MAX_PATH;
    ofn.lpstrFilter     = "All Files\0*.*\0Text Files\0*.txt\0\0";
    ofn.nFilterIndex    = 1;
    ofn.lpstrTitle      = "Select a File";
    ofn.Flags           = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST;

    if (GetOpenFileNameA(&ofn)) {
        return string(filePath);
    }
    return "";   // user cancelled
}

string getInput(const string& label) {
    cout << "  " << label;
    string s;
    getline(cin, s);
    if (!s.empty() && s.back() == '\r') s.pop_back();
    return s;
}

void printBanner() {
    cout << "\n";
    cout << "  +----------------------------------------------------------+\n";
    cout << "  |          C I P H E R G A T E                             |\n";
    cout << "  |     Dual-Layer File Encryption System                    |\n";
    cout << "  +---------------------------------------------- -----------+\n";
    cout << "  |  Course    : PROG 112  OOP Sessional                     |\n";
    cout << "  |  Dept      : Cyber Security Engineering                  |\n";
    cout << "  |  Institute : University of Frontier Technology Bangladesh|\n";
    cout << "  +----------------------------------------------------------+\n";
}

void printMenu() {
    cout << "\n";
    cout << "  +------------------------------+\n";
    cout << "  |          MAIN MENU           |\n";
    cout << "  +------------------------------+\n";
    cout << "  |   1.  Add File               |\n";
    cout << "  |   2.  Read File              |\n";
    cout << "  |   3.  Exit                   |\n";
    cout << "  +------------------------------+\n";
    cout << "  Choice: ";
}


// ╔══════════════════════════════════════════════════════════════╗
// ║                     encryptAgain()                         ║
// ╚══════════════════════════════════════════════════════════════╝

void encryptAgain(const string& path, const string& password) {
    try {
        vector<uint8_t> plainData = FileManager::readFile(path);
        vector<uint8_t> encData   = CipherEngine::encryptFile(plainData, password);

        if (FileManager::writeFile(path, encData)) {
            // FIX: update state to encrypted after re-encrypting
            db.setState(path, true);
            db.save();
            cout << "  [OK] File has been re-encrypted successfully.\n";
        } else {
            cout << "  [ERROR] Could not write re-encrypted file.\n";
        }
    } catch (const exception& e) {
        cout << "  [ERROR] " << e.what() << "\n";
    }
}


// ╔══════════════════════════════════════════════════════════════╗
// ║                       addFile()                            ║
// ╚══════════════════════════════════════════════════════════════╝

void addFile() {
    cout << "\n  -- Add File ----------------------------------------------\n";

    cout << "  Opening file dialog...\n";
    string filePath = openFileDialog();
    if (filePath.empty()) {
        cout << "  [INFO] No file selected. Returning to menu.\n";
        return;
    }
    cout << "  Selected : " << filePath << "\n";

    if (db.hasRecord(filePath)) {
        cout << "  [ERROR] File already registered in database.\n";
        cout << "          Use option 2 (Read File) to access it.\n";
        return;
    }

    string password = getInput("Enter password         : ");
    if (password.empty()) {
        cout << "  [ERROR] Password cannot be empty.\n";
        return;
    }

    string confirmPass = getInput("Confirm password       : ");
    if (password != confirmPass) {
        cout << "  [ERROR] Passwords do not match. Please try again.\n";
        return;
    }

    string encKey = getInput("Enter encryption key   : ");
    if (encKey.empty()) {
        cout << "  [ERROR] Encryption key cannot be empty.\n";
        return;
    }

    try {
        vector<uint8_t> fileData      = FileManager::readFile(filePath);
        vector<uint8_t> encryptedFile = CipherEngine::encryptFile(fileData, password);

        if (!FileManager::writeFile(filePath, encryptedFile)) {
            cout << "  [ERROR] Could not write encrypted file to disk.\n";
            return;
        }

        string passCipher = CipherEngine::encryptPassword(password, encKey);

        db.addRecord(filePath, passCipher);   // state = true (encrypted) by default
        db.save();

        cout << "\n  +----------------------------------------------+\n";
        cout << "  |  SUCCESS : File encrypted and registered!    |\n";
        cout << "  +----------------------------------------------+\n";
        cout << "  File     : " << filePath << "  (encrypted on disk)\n";
        cout << "  Database : ciphergate.db  (password stored securely)\n";

    } catch (const exception& e) {
        cout << "  [ERROR] " << e.what() << "\n";
    }
}


// ╔══════════════════════════════════════════════════════════════╗
// ║                      readFile()                            ║
// ╚══════════════════════════════════════════════════════════════╝

void readFile() {
    cout << "\n  -- Read File ---------------------------------------------\n";

    cout << "  Opening file dialog...\n";
    string filePath = openFileDialog();
    if (filePath.empty()) {
        cout << "  [INFO] No file selected. Returning to menu.\n";
        return;
    }
    cout << "  Selected : " << filePath << "\n";

    string storedCipher;
    if (!db.getRecord(filePath, storedCipher)) {
        cout << "  [ERROR] No record found for this file in the database.\n";
        cout << "          Please add it first using option 1.\n";
        return;
    }

    // FIX: check if file is already decrypted — prevent double XOR corruption
    if (!db.isEncrypted(filePath)) {
        cout << "  [INFO] This file is already in decrypted state.\n";
        cout << "         Open it directly or use Encrypt Again option.\n";

        cout << "\n  Encrypt file now? (y/n) : ";
        string choice;
        getline(cin, choice);
        if (!choice.empty() && (choice[0] == 'y' || choice[0] == 'Y')) {
            string encKey   = getInput("Enter encryption key   : ");
            string password = getInput("Enter password         : ");

            try {
                string storedPassword = CipherEngine::decryptPassword(storedCipher, encKey);
                if (storedPassword != password) {
                    cout << "\n  +----------------------------------------------+\n";
                    cout << "  |  ACCESS DENIED : Wrong Password or Key.      |\n";
                    cout << "  +----------------------------------------------+\n";
                    return;
                }
                encryptAgain(filePath, password);
            } catch (const exception& e) {
                cout << "  [ERROR] " << e.what() << "\n";
            }
        }
        return;
    }

    string encKey   = getInput("Enter encryption key   : ");
    string password = getInput("Enter password         : ");

    try {
        string storedPassword = CipherEngine::decryptPassword(storedCipher, encKey);

        // FIX: clearer error message — wrong password OR wrong key
        if (storedPassword != password) {
            cout << "\n  +----------------------------------------------+\n";
            cout << "  |  ACCESS DENIED : Wrong Password or Key.      |\n";
            cout << "  +----------------------------------------------+\n";
            return;
        }

        vector<uint8_t> encData = FileManager::readFile(filePath);
        vector<uint8_t> decData = CipherEngine::decryptFile(encData, password);

        if (!FileManager::writeFile(filePath, decData)) {
            cout << "  [ERROR] Could not write decrypted file to disk.\n";
            return;
        }

        // FIX: update state to decrypted
        db.setState(filePath, false);
        db.save();

        cout << "\n  +----------------------------------------------+\n";
        cout << "  |  SUCCESS : File decrypted successfully!      |\n";
        cout << "  +----------------------------------------------+\n";
        cout << "  File is now readable: " << filePath << "\n";

        cout << "\n  Encrypt file again? (y/n) : ";
        string again;
        getline(cin, again);
        if (!again.empty() && (again[0] == 'y' || again[0] == 'Y')) {
            encryptAgain(filePath, password);
        } else {
            cout << "  [OK] File left in decrypted state.\n";
        }

    } catch (const exception& e) {
        cout << "  [ERROR] " << e.what() << "\n";
    }
}


// ╔══════════════════════════════════════════════════════════════╗
// ║                         main()                             ║
// ╚══════════════════════════════════════════════════════════════╝

int main() {
    // Get the folder where .exe is located
    char exePath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    string exeDir = string(exePath);
    exeDir = exeDir.substr(0, exeDir.find_last_of("\\/"));
    string dbPath = exeDir + "\\ciphergate.db";

    db.setPath(dbPath);

    printBanner();

    db.load();
    cout << "\n  Database loaded: " << dbPath << "\n";

    while (true) {
        printMenu();

        string choice;
        getline(cin, choice);
        if (!choice.empty() && choice.back() == '\r') choice.pop_back();

        if (choice == "1") {
            addFile();
        } else if (choice == "2") {
            readFile();
        } else if (choice == "3") {
            cout << "\n  Goodbye. Stay secure.\n\n";
            break;
        } else {
            cout << "  [!] Invalid input. Please enter 1, 2, or 3.\n";
        }
    }

    return 0;
}