open Caqti.Templater

let last_insert_rowid = static T.(unit -->! int) "SELECT last_insert_rowid()"

module Webauthn_T = struct
  let p256 =
    let encode pub = Ok (Mirage_crypto_ec.P256.Dsa.pub_to_octets pub)
    and decode s =
      Mirage_crypto_ec.P256.Dsa.pub_of_octets s
      |> Result.map_error (fun e ->
          Fmt.str "Error converting P256 pubkey: %a" Mirage_crypto_ec.pp_error e)
    in
    Caqti.Template.Row_type.custom T.string ~encode ~decode

  let challenge =
    let encode challenge = Ok (Webauthn.challenge_to_string challenge)
    and decode s =
      Webauthn.challenge_of_string s
      |> Option.to_result ~none:"Invalid WebAuthn challenge" in
    Caqti.Template.Row_type.custom T.string ~encode ~decode
end

module User = struct
  type t = string

  let migrate =
    static T.(unit -->. unit)
      "CREATE TABLE IF NOT EXISTS user (
      \  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
      \  uid TEXT NOT NULL UNIQUE,
      \  name TEXT NOT NULL UNIQUE,
      \  active BOOLEAN NOT NULL
      )"

  let insert =
    static T.(t2 string string -->. unit)
      "INSERT INTO user (uid, name, active) VALUES ($1, $2, false)"

  let get =
    static T.(int -->! t3 string string bool)
      "SELECT uid, name, active FROM user WHERE id = $1"

  let get_by_name =
    static T.(string -->? t2 int (t3 string string bool))
      "SELECT id, uid, name, active FROM user WHERE name = $1"

  let get_by_uid =
    static T.(string -->? t2 int (t3 string string bool))
      "SELECT id, uid, name, active FROM user WHERE uid = $1"

  let user_listing =
    static T.(unit -->* t3 int string string)
      "SELECT user.id, user.uid, user.name
       FROM user
       WHERE active = TRUE"

  let activate =
    static T.(int -->. unit)
      "UPDATE user SET active = TRUE WHERE id = $1"
end

module Credential = struct
  type t =
    { pubkey : Mirage_crypto_ec.P256.Dsa.pub
    ; cid : string
    ; sign_count : int32
    ; x5c : string option }

  let credential =
    let encode { pubkey; cid; sign_count; x5c } = Ok (pubkey, cid, sign_count, x5c)
    and decode (pubkey, cid, sign_count, x5c) = Ok { pubkey; cid; sign_count; x5c }
    in
    Caqti.Template.Row_type.custom
      T.(t4 Webauthn_T.p256 string int32 (option string))
      ~encode ~decode

  let migrate =
    static T.(unit -->. unit)
      "CREATE TABLE IF NOT EXISTS credential (
      \  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
      \  user INTEGER NOT NULL,
      \  pub TEXT NOT NULL,
      \  credential_id TEXT NOT NULL,
      \  sign_count INTEGER NOT NULL,
      \  x5c TEXT,
      \  FOREIGN KEY(user) REFERENCES user(id)
      )"

  let for_user_id =
    static T.(int -->* credential)
      "SELECT pub, credential_id, sign_count, x5c
       FROM credential
       WHERE user = $1"

  let credential_ids_for_user =
    static T.(int -->* string)
      "SELECT credential_id
       FROM credential
       WHERE user = $1"

  let insert =
    static T.(t2 int credential -->. unit)
      "INSERT INTO credential (user, pub, credential_id, sign_count, x5c)
       VALUES (?, ?, ?, ?, ?)"

  let update_sign_count =
    static T.(t2 int int32 -->. unit)
      "UPDATE credential
       SET sign_count = $2
       WHERE id = $1"

  let lookup =
    static T.(t2 string string -->? t2 string credential)
      "SELECT user.uid, c.pub, c.credential_id, c.sign_count, c.x5c
       FROM credential c
       LEFT JOIN user ON user.id = c.user
       WHERE user.name = $1 AND c.credential_id = $2"
end

module Registration_challenge = struct
  type t = Webauthn.challenge

  let migrate =
    static T.(unit -->. unit)
      "CREATE TABLE IF NOT EXISTS registration_challenge (
      \  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
      \  user INTEGER NOT NULL,
      \  challenge TEXT NOT NULL,
      \  timestamp INTEGER NOT NULL
      )"

  let insert =
    static T.(t3 int Webauthn_T.challenge int -->. unit)
      "INSERT INTO registration_challenge (user, challenge, timestamp)
       VALUES ($1, $2, $3)"

  let remove =
    static T.(int -->. unit)
      "DELETE FROM registration_challenge WHERE id = $1"

  let find =
    static T.(t2 string Webauthn_T.challenge -->? t4 int int int string)
      "SELECT r.id, r.timestamp, user.id, user.name FROM registration_challenge r
       INNER JOIN user ON user.id = r.user
       WHERE user.uid = $1 AND r.challenge = $2"

  let expire =
    static T.(int -->. unit)
      "DELETE FROM registration_challenge
       WHERE timestamp < $1"
end

module Authentication_challenge = struct
  let migrate =
    static T.(unit -->. unit)
      "CREATE TABLE IF NOT EXISTS authentication_challenge (
      \  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
      \  user INTEGER NOT NULL,
      \  challenge TEXT NOT NULL,
      \  timestamp INTEGER NOT NULL,
      \  FOREIGN KEY(user) REFERENCES user(id)
      )"

  let insert =
    static T.(t3 int Webauthn_T.challenge int -->. unit)
      "INSERT INTO authentication_challenge (user, challenge, timestamp)
       VALUES ($1, $2, $3)"

  let remove =
    static T.(int -->. unit)
      "DELETE FROM authentication_challenge WHERE id = $1"

  let find =
    static T.(t2 string Webauthn_T.challenge -->? t2 int int)
      "SELECT r.id, r.timestamp FROM authentication_challenge r
       INNER JOIN user ON user.id = r.user
       WHERE user.uid = ? AND r.challenge = ?"

  let expire =
    static T.(int -->. unit)
      "DELETE FROM authentication_challenge
       WHERE timestamp < $1"
end
