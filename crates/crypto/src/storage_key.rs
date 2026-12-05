//! Ключ локального хранилища (§8.6).
//!
//! `db_key` шифруется `Argon2id(PIN)`; результат хранится в Android Keystore /
//! OS-хранилище десктопа. Без PIN приложение не открывает БД.
//!
//! PIN опционален. При отказе UI обязан показать, что содержимое доступно
//! любому, кто получил устройство, — §2.2 прямо относит скомпрометированное
//! устройство к тому, от чего защиты нет и быть не может.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

/// Параметры Argon2id.
///
/// Подобраны под слабый Android-телефон: вывод ключа не должен занимать
/// больше секунды на устройстве уровня Android 9 (§13.1), иначе разблокировка
/// станет заметно раздражающей и пользователь отключит PIN.
///
/// Числа **ещё не измерены** на реальном минимальном устройстве — замер
/// остаётся задачей, и вместе с ним сюда придёт модель и время. Менять их
/// от этого не страшно: параметры записываются рядом с солью в самой базе
/// (`store::META_DB_KDF`) и читаются при открытии, поэтому заведённая вчера
/// база откроется своими числами, а не теми, что окажутся в сборке. До того
/// как это было сделано, любая правка здесь запирала все существующие базы
/// молча — отличить «числа сменились» от «PIN не тот» нечем.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Память, КиБ.
    pub memory_kib: u32,
    /// Число проходов.
    pub iterations: u32,
    /// Степень параллелизма.
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 }
    }
}

/// Длина записи параметров — три числа по четыре байта.
pub const KDF_PARAMS_LEN: usize = 12;

impl KdfParams {
    /// Записывает параметры в служебную строку базы.
    ///
    /// Старший байт вперёд, как у всего остального в этом дереве; порядок
    /// полей — память, проходы, параллелизм.
    #[must_use]
    pub fn encode(self) -> [u8; KDF_PARAMS_LEN] {
        let mut out = [0u8; KDF_PARAMS_LEN];
        out[0..4].copy_from_slice(&self.memory_kib.to_be_bytes());
        out[4..8].copy_from_slice(&self.iterations.to_be_bytes());
        out[8..12].copy_from_slice(&self.parallelism.to_be_bytes());
        out
    }

    /// Читает параметры обратно.
    ///
    /// `None` на любую негодность: длина не та, число вне предела.
    ///
    /// # Предел здесь обязателен, и это нашла проверка
    ///
    /// Запись лежит в базе **открыто**, то есть испортить её может и сбой
    /// файла, и чужая рука. Первая редакция отвергала только ноль — и шесть
    /// кириллических букв, положенных в эту строку тестом, дали двенадцать
    /// байт, то есть числа порядка трёх миллиардов. `Params::new` на них
    /// не отказывает, а **паникует**: `attempt to multiply with overflow`
    /// в `argon2-0.5.3/src/params.rs:119`. Приложение падало бы при каждом
    /// открытии базы, и починить это человек не смог бы ничем.
    ///
    /// Пределы названы здесь числами, а не взяты из `argon2`: они про то,
    /// что осмысленно для разблокировки телефона, а не про то, что
    /// библиотека согласна посчитать. Гигабайт памяти на вывод ключа
    /// телефон не даст вовсе; шестьдесят четыре прохода — это минуты
    /// ожидания; `memory_kib >= 8 * parallelism` требует сам Argon2
    /// (по блоку на полосу), и без этого условия `Params::new` отказал бы
    /// уже при открытии, то есть выглядел бы неверным PIN.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; KDF_PARAMS_LEN] = bytes.try_into().ok()?;
        let number = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
        let params =
            KdfParams { memory_kib: number(0), iterations: number(4), parallelism: number(8) };
        let sane = (8..=1_048_576).contains(&params.memory_kib)
            && (1..=64).contains(&params.iterations)
            && (1..=64).contains(&params.parallelism)
            && params.memory_kib >= 8 * params.parallelism;
        sane.then_some(params)
    }
}

/// Длина соли.
pub const SALT_LEN: usize = 16;

/// Выводит ключ шифрования `db_key` из PIN.
///
/// Соль хранится рядом с зашифрованным `db_key` в открытом виде — это её
/// штатный режим; секретность соли не требуется.
pub fn derive_from_pin(
    pin: &str,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(params.memory_kib, params.iterations, params.parallelism, Some(32))
        .map_err(|_| CryptoError::BadKeyMaterial)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(pin.as_bytes(), salt, out.as_mut())
        .map_err(|_| CryptoError::BadKeyMaterial)?;
    Ok(out)
}

/// Генерирует новую соль.
#[must_use]
pub fn generate_salt() -> [u8; SALT_LEN] {
    use rand_core::RngCore;
    let mut salt = [0u8; SALT_LEN];
    rand_core::OsRng.fill_bytes(&mut salt);
    salt
}

/// Генерирует `db_key` (§3).
#[must_use]
pub fn generate_db_key() -> Zeroizing<[u8; 32]> {
    use rand_core::RngCore;
    let mut key = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(key.as_mut());
    key
}

/// Длина nonce, которым начинается запечатанное поле.
pub const FIELD_NONCE_LEN: usize = 24;

/// Запечатывает поле базы ключом `db_key` (§12).
///
/// Живёт здесь, а не в `ratatosk-store`, из-за §8.1: комбинирование
/// примитивов должно быть **в одном модуле, покрытом тест-векторами**.
/// Хранилищу остаётся решать, что шифровать, а не как.
///
/// `aad` привязывает шифротекст к его месту: имя столбца вместе с ключом
/// строки. Без этого шифротекст можно переставить из строки в строку, и
/// расшифровка пройдёт успешно — подменив содержимое чужого сообщения на
/// содержимое своего.
///
/// Nonce случайный и едет впереди шифротекста: одно и то же поле
/// переписывается (правка статуса, повторная запись), а повтор nonce
/// на одном ключе разрушает XChaCha20 целиком.
pub fn seal_field(db_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use rand_core::RngCore;
    let mut nonce = [0u8; FIELD_NONCE_LEN];
    rand_core::OsRng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(db_key));
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(&nonce), aad, &mut buffer)
        .map_err(|_| CryptoError::BadKeyMaterial)?;

    let mut out = Vec::with_capacity(FIELD_NONCE_LEN + buffer.len() + 16);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buffer);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Распечатывает поле базы.
///
/// Отказ означает либо неверный PIN, либо порчу файла, либо перестановку
/// шифротекста между строками. Различать их незачем: во всех трёх случаях
/// читать нечего.
pub fn open_field(db_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    const TAG_LEN: usize = 16;
    if sealed.len() < FIELD_NONCE_LEN + TAG_LEN {
        return Err(CryptoError::Decrypt);
    }
    let (nonce, rest) = sealed.split_at(FIELD_NONCE_LEN);
    let (ciphertext, tag) = rest.split_at(rest.len() - TAG_LEN);

    let cipher = XChaCha20Poly1305::new(Key::from_slice(db_key));
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_in_place_detached(
            XNonce::from_slice(nonce),
            aad,
            buffer.as_mut_slice(),
            tag.into(),
        )
        .map_err(|_| CryptoError::Decrypt)?;
    Ok(buffer)
}

/// Сколько символов в группе показанного ключа.
const KEY_GROUP_LEN: usize = 4;

/// Показывает ключ базы человеку (§12).
///
/// **Ключ придётся переписать руками**, и от этого весь вид: base32 без
/// похожих знаков (тот же алфавит, что у отпечатка §3 — «0 или O» человек
/// не должен решать по-разному в разных местах приложения), группами
/// по четыре. Тридцать два байта дают 52 символа, то есть тринадцать групп.
///
/// Длинно, и короче не выйдет: это ключ, а не пароль. Сокращать его —
/// значит сокращать защиту архива, который уедет на флешке.
#[must_use]
pub fn key_text(key: &[u8; 32]) -> String {
    let text = crate::identity::crockford().encode(key);
    text.as_bytes()
        .chunks(KEY_GROUP_LEN)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// Читает ключ, переписанный человеком.
///
/// Разделители и регистр не важны: человек перепишет как получится,
/// и отказывать ему из-за строчной буквы значит отказывать зря.
///
/// # Errors
///
/// [`CryptoError::BadKeyMaterial`], если строка не разбирается или в ней
/// не тридцать два байта.
pub fn key_from_text(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let bytes = crate::identity::crockford()
        .decode(cleaned.as_bytes())
        .map_err(|_| CryptoError::BadKeyMaterial)?;
    let key: [u8; 32] = bytes.as_slice().try_into().map_err(|_| CryptoError::BadKeyMaterial)?;
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Быстрые параметры: боевые в тестах дают минуты на весь набор.
    fn fast() -> KdfParams {
        KdfParams { memory_kib: 8, iterations: 1, parallelism: 1 }
    }

    #[test]
    fn field_round_trips() {
        let key = [7u8; 32];
        let sealed = seal_field(&key, b"messages.body:abc", "привет".as_bytes()).unwrap();
        assert_eq!(
            &open_field(&key, b"messages.body:abc", &sealed).unwrap()[..],
            "привет".as_bytes()
        );
    }

    #[test]
    fn a_wrong_key_is_refused() {
        let sealed = seal_field(&[7u8; 32], b"aad", b"x").unwrap();
        assert!(open_field(&[8u8; 32], b"aad", &sealed).is_err());
    }

    #[test]
    fn ciphertext_cannot_be_moved_to_another_row() {
        // Главное, ради чего здесь AAD: без него шифротекст чужого сообщения
        // подставляется в свою строку, и расшифровка проходит успешно.
        let key = [7u8; 32];
        let sealed = seal_field(&key, b"messages.body:row-1", "чужое".as_bytes()).unwrap();
        assert!(open_field(&key, b"messages.body:row-2", &sealed).is_err());
    }

    #[test]
    fn the_same_plaintext_seals_differently_each_time() {
        // Повтор nonce на одном ключе разрушает XChaCha20, а поля
        // переписываются.
        let key = [7u8; 32];
        assert_ne!(
            seal_field(&key, b"aad", "одно и то же".as_bytes()).unwrap(),
            seal_field(&key, b"aad", "одно и то же".as_bytes()).unwrap()
        );
    }

    #[test]
    fn truncated_input_is_refused_without_panic() {
        let key = [7u8; 32];
        let sealed = seal_field(&key, b"aad", b"x").unwrap();
        for cut in 0..sealed.len() {
            assert!(open_field(&key, b"aad", &sealed[..cut]).is_err(), "обрез {cut}");
        }
    }

    #[test]
    fn an_empty_field_round_trips() {
        let key = [7u8; 32];
        let sealed = seal_field(&key, b"aad", b"").unwrap();
        assert!(open_field(&key, b"aad", &sealed).unwrap().is_empty());
    }

    #[test]
    fn derivation_is_deterministic() {
        let salt = [1u8; SALT_LEN];
        let a = derive_from_pin("1234", &salt, fast()).unwrap();
        let b = derive_from_pin("1234", &salt, fast()).unwrap();
        assert_eq!(*a, *b);
    }

    #[test]
    fn different_pins_give_different_keys() {
        let salt = [1u8; SALT_LEN];
        assert_ne!(
            *derive_from_pin("1234", &salt, fast()).unwrap(),
            *derive_from_pin("1235", &salt, fast()).unwrap()
        );
    }

    #[test]
    fn different_salts_give_different_keys() {
        assert_ne!(
            *derive_from_pin("1234", &[1u8; SALT_LEN], fast()).unwrap(),
            *derive_from_pin("1234", &[2u8; SALT_LEN], fast()).unwrap()
        );
    }

    #[test]
    fn salts_are_not_repeated() {
        assert_ne!(generate_salt(), generate_salt());
    }

    #[test]
    fn db_keys_are_not_repeated() {
        assert_ne!(*generate_db_key(), *generate_db_key());
    }

    #[test]
    fn a_shown_key_reads_back() {
        let key = [7u8; 32];
        let text = key_text(&key);
        assert_eq!(text.len(), 52 + 12, "52 символа и двенадцать дефисов");
        assert_eq!(*key_from_text(&text).unwrap(), key);
    }

    #[test]
    fn a_key_written_down_by_a_human_still_reads() {
        // Человек перепишет как получится: строчными, с пробелами вместо
        // дефисов, с лишним пробелом в конце. Отказывать ему из-за этого
        // значит отказывать зря — а второй попытки у него может не быть.
        let key = [0xABu8; 32];
        let text = key_text(&key).to_lowercase().replace('-', " ");
        assert_eq!(*key_from_text(&format!("  {text} ")).unwrap(), key);
    }

    #[test]
    fn a_key_that_is_not_a_key_is_refused() {
        assert!(key_from_text("").is_err(), "пустая строка — не ключ");
        assert!(key_from_text("0123").is_err(), "коротко");
        assert!(key_from_text(&key_text(&[1u8; 32])[..20]).is_err(), "обрезано");
    }

    #[test]
    fn kdf_parameters_survive_the_round_trip() {
        let params = KdfParams { memory_kib: 19_456, iterations: 2, parallelism: 4 };
        assert_eq!(KdfParams::decode(&params.encode()), Some(params));
        assert_eq!(KdfParams::decode(&KdfParams::default().encode()), Some(KdfParams::default()));
    }

    #[test]
    fn spoiled_kdf_parameters_are_refused_instead_of_derived_from() {
        // Числа едут в базу открыто, значит испортить их может и порча файла,
        // и чужая рука. Ноль здесь обязан стать отказом: `Params::new`
        // на нём откажет позже, и отказ этот человек увидит как неверный PIN.
        assert_eq!(KdfParams::decode(&[]), None, "пусто — не параметры");
        assert_eq!(KdfParams::decode(&[0u8; 11]), None, "коротко");
        assert_eq!(KdfParams::decode(&[0u8; 13]), None, "длинно");
        let mut bytes = KdfParams::default().encode();
        bytes[0..4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(KdfParams::decode(&bytes), None, "нулевая память");
        bytes = KdfParams::default().encode();
        bytes[4..8].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(KdfParams::decode(&bytes), None, "нулевое число проходов");
        bytes = KdfParams::default().encode();
        bytes[8..12].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(KdfParams::decode(&bytes), None, "нулевой параллелизм");
    }

    #[test]
    fn huge_kdf_parameters_are_refused_without_a_panic() {
        // Поломка, найденная проверкой в `core/vault.rs`: шесть кириллических
        // букв в этой строке дают двенадцать байт с числами порядка трёх
        // миллиардов, и `Params::new` на них не отказывает, а паникует
        // переполнением умножения. Падение при каждом открытии базы человек
        // не починит ничем, поэтому предел стоит здесь, а не там.
        assert_eq!(KdfParams::decode("ерунда".as_bytes()), None, "мусор той же длины");

        let huge = KdfParams { memory_kib: u32::MAX, iterations: u32::MAX, parallelism: u32::MAX };
        assert_eq!(KdfParams::decode(&huge.encode()), None, "всё по максимуму");

        let much_memory = KdfParams { memory_kib: 2_097_152, iterations: 3, parallelism: 1 };
        assert_eq!(KdfParams::decode(&much_memory.encode()), None, "два гигабайта");

        let many_passes = KdfParams { memory_kib: 65536, iterations: 65, parallelism: 1 };
        assert_eq!(KdfParams::decode(&many_passes.encode()), None, "шестьдесят пять проходов");

        // И условие самого Argon2: по блоку памяти на полосу.
        let thin = KdfParams { memory_kib: 8, iterations: 1, parallelism: 2 };
        assert_eq!(KdfParams::decode(&thin.encode()), None, "памяти меньше, чем полос");

        // А то, что в пределе, проходит — иначе проверка стерегла бы отказ
        // всему подряд.
        let edge = KdfParams { memory_kib: 8, iterations: 1, parallelism: 1 };
        assert_eq!(KdfParams::decode(&edge.encode()), Some(edge), "самое дешёвое годится");
        let ceiling = KdfParams { memory_kib: 1_048_576, iterations: 64, parallelism: 64 };
        assert_eq!(KdfParams::decode(&ceiling.encode()), Some(ceiling), "и самое дорогое тоже");
    }

    #[test]
    fn different_kdf_parameters_derive_different_keys() {
        // Без этого две проверки выше были бы о байтах, а не о том, зачем
        // параметры вообще записаны: смена чисел меняет ключ, и потому
        // они принадлежат базе, а не сборке.
        let salt = [3u8; SALT_LEN];
        let weak = KdfParams { memory_kib: 8, iterations: 1, parallelism: 1 };
        let other = KdfParams { memory_kib: 16, iterations: 1, parallelism: 1 };
        let a = derive_from_pin("0000", &salt, weak).unwrap();
        let b = derive_from_pin("0000", &salt, other).unwrap();
        assert_ne!(*a, *b, "другие параметры — другой ключ");
    }
}
