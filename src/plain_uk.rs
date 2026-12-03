//! Ukrainian wording for the plain-language results (src/plain.rs).
//!
//! Each entry pairs the English sentence used in plain.rs with its Ukrainian
//! version. A test in plain.rs reads plain.rs itself and fails if any sentence
//! passed to `tr(lang, ...)` has no entry here.

pub const UK: &[(&str, &str)] = &[
    (
        "We looked at the file without opening or installing it. A check like this can't promise that a file is safe.",
        "Ми переглянули файл, не відкриваючи й не встановлюючи його. Така перевірка не може гарантувати, що файл безпечний.",
    ),
    (
        "It can read and change any part of the computer's memory.",
        "Він може читати й змінювати будь-яку частину пам’яті комп’ютера.",
    ),
    (
        "It can hand protected memory to ordinary programs.",
        "Він може передавати захищену пам’ять звичайним програмам.",
    ),
    (
        "It can look inside other programs while they run.",
        "Він може зазирати всередину інших програм, поки вони працюють.",
    ),
    (
        "It can stop other programs or take control of them.",
        "Він може зупиняти інші програми або перебирати над ними контроль.",
    ),
    (
        "It can make other programs run its code.",
        "Він може змушувати інші програми виконувати його код.",
    ),
    (
        "It can change what programs are allowed to do.",
        "Він може змінювати, що саме дозволено робити програмам.",
    ),
    (
        "It can load other drivers onto the computer.",
        "Він може завантажувати на комп’ютер інші драйвери.",
    ),
    (
        "It can change the processor's built-in protection settings.",
        "Він може змінювати вбудовані захисні налаштування процесора.",
    ),
    (
        "It talks directly to the computer's hardware.",
        "Він напряму звертається до обладнання комп’ютера.",
    ),
    (
        "It looks up some parts of Windows only while running, so we can't see everything it uses.",
        "Деякі частини Windows він шукає лише під час роботи, тож ми не бачимо всього, чим він користується.",
    ),
    (
        "It gets a message every time a program starts or stops.",
        "Він отримує повідомлення щоразу, коли запускається або закривається будь-яка програма.",
    ),
    (
        "It can read and write files on its own.",
        "Він може самостійно читати й записувати файли.",
    ),
    (
        "It can change Windows settings.",
        "Він може змінювати налаштування Windows.",
    ),
    (
        "It collects information about the computer.",
        "Він збирає відомості про комп’ютер.",
    ),
    (
        "It can send or receive network traffic.",
        "Він може надсилати й отримувати дані через мережу.",
    ),
    (
        "It can see files as they are opened.",
        "Він бачить файли в момент їх відкриття.",
    ),
    (
        "It can deliberately stop the computer (a \"blue screen\").",
        "Він може навмисно зупинити комп’ютер («синій екран»).",
    ),
    (
        "It's a sound driver. It lets Windows use speakers, headphones and microphones.",
        "Це звуковий драйвер. Він дає Windows змогу працювати з динаміками, навушниками й мікрофонами.",
    ),
    (
        "It's a network driver. It lets Windows send and receive data over a network.",
        "Це мережевий драйвер. Він дає Windows змогу надсилати й отримувати дані через мережу.",
    ),
    (
        "It's a storage driver. It lets Windows use disks and other storage.",
        "Це драйвер накопичувачів. Він дає Windows змогу працювати з дисками та іншими сховищами даних.",
    ),
    (
        "It's a driver for USB devices.",
        "Це драйвер для USB-пристроїв.",
    ),
    (
        "It's a graphics driver. It lets Windows use the screen and graphics card.",
        "Це графічний драйвер. Він дає Windows змогу працювати з екраном і відеокартою.",
    ),
    (
        "It's a driver for keyboards, mice or other input devices.",
        "Це драйвер для клавіатур, мишей чи інших пристроїв введення.",
    ),
    (
        "It's a driver that watches files as they are opened and saved.",
        "Це драйвер, який стежить за файлами, коли їх відкривають і зберігають.",
    ),
    (
        "It's a small helper driver that programs on the computer can send requests to.",
        "Це невеликий допоміжний драйвер, якому програми на комп’ютері можуть надсилати запити.",
    ),
    (
        "It's a driver that sits between a device and Windows and passes messages along.",
        "Це драйвер, який стоїть між пристроєм і Windows та передає повідомлення далі.",
    ),
    (
        "It's a driver that finds and manages other devices.",
        "Це драйвер, який знаходить інші пристрої та керує ними.",
    ),
    (
        "It's a driver for a piece of hardware.",
        "Це драйвер для певного обладнання.",
    ),
    ("It's a Windows driver.", "Це драйвер Windows."),
    ("This file is empty", "Цей файл порожній"),
    (
        "There is nothing inside it to check.",
        "У ньому немає нічого, що можна перевірити.",
    ),
    (
        "Download the driver again from where you got it.",
        "Завантажте драйвер ще раз із того ж місця.",
    ),
    ("This isn't a driver file", "Це не файл драйвера"),
    (
        "Windows drivers have a specific format, and this file doesn't have it.",
        "Драйвери Windows мають особливий формат, а цей файл — ні.",
    ),
    (
        "Make sure you picked the right file. Driver files usually end in \".sys\".",
        "Переконайтеся, що вибрали правильний файл. Назви файлів драйверів зазвичай закінчуються на «.sys».",
    ),
    ("This file looks damaged", "Схоже, цей файл пошкоджений"),
    (
        "Parts of it are broken or missing, so it can't be checked properly.",
        "Частини файлу пошкоджені або відсутні, тож його не вдається перевірити як слід.",
    ),
    (
        "Don't install it. Download the driver again, ideally from the device maker's website.",
        "Не встановлюйте його. Завантажте драйвер ще раз — найкраще із сайту виробника пристрою.",
    ),
    (
        "This file is too big to check",
        "Цей файл завеликий для перевірки",
    ),
    (
        "Drivers are normally much smaller than this.",
        "Зазвичай драйвери набагато менші.",
    ),
    (
        "Make sure you picked the right file.",
        "Переконайтеся, що вибрали правильний файл.",
    ),
    ("We couldn't open this file", "Не вдалося відкрити цей файл"),
    (
        "It may have been moved, or this app isn't allowed to read it.",
        "Можливо, його перемістили або в DriverGate немає дозволу його читати.",
    ),
    (
        "Try choosing the file again.",
        "Спробуйте вибрати файл ще раз.",
    ),
    (
        "We couldn't check this file",
        "Не вдалося перевірити цей файл",
    ),
    (
        "Something went wrong while reading it.",
        "Під час читання файлу щось пішло не так.",
    ),
    (
        "This is a regular program, not a driver",
        "Це звичайна програма, а не драйвер",
    ),
    (
        "This app checks drivers only, so we didn't look further.",
        "DriverGate перевіряє лише драйвери, тож далі ми не дивилися.",
    ),
    (
        "If you expected a driver, make sure you picked the right file.",
        "Якщо ви очікували драйвер, переконайтеся, що вибрали правильний файл.",
    ),
    (
        "We can't look inside this driver",
        "Ми не можемо зазирнути всередину цього драйвера",
    ),
    (
        "It was made for a different kind of processor, so we couldn't see what it does.",
        "Його створено для іншого типу процесора, тож ми не змогли побачити, що він робить.",
    ),
    (
        "Only install it if it came directly from the company that made your device.",
        "Встановлюйте його, лише якщо він отриманий безпосередньо від компанії, що виготовила ваш пристрій.",
    ),
    (
        "We're not sure this is a driver",
        "Ми не впевнені, що це драйвер",
    ),
    (
        "It is a Windows file, but it doesn't look like a normal driver.",
        "Це файл для Windows, але він не схожий на звичайний драйвер.",
    ),
    (
        "Make sure you picked the right file before going further.",
        "Перш ніж продовжувати, переконайтеся, що вибрали правильний файл.",
    ),
    (
        "This driver has powerful abilities",
        "Цей драйвер має потужні можливості",
    ),
    (
        "Some of what it can do could be misused. That doesn't mean it's harmful, because many real drivers need these abilities, but it's worth being careful.",
        "Дещо з того, що він уміє, можна використати на шкоду. Це не означає, що він шкідливий, — багатьом справжнім драйверам такі можливості потрібні, — але варто бути обережними.",
    ),
    (
        "Only install it if it came directly from the company that made your device. If you're not sure where it came from, don't install it.",
        "Встановлюйте його, лише якщо він отриманий безпосередньо від компанії, що виготовила ваш пристрій. Якщо ви не впевнені, звідки він, не встановлюйте його.",
    ),
    (
        "This driver does more than expected",
        "Цей драйвер робить більше, ніж очікувалося",
    ),
    (
        "Drivers like this one don't normally need some of the things it can do. That doesn't prove it's harmful, but it's a reason to be careful.",
        "Драйверам такого типу зазвичай не потрібна частина того, що він уміє. Це не доводить, що він шкідливий, але це привід бути обережними.",
    ),
    (
        "Only install it if it came directly from the company that made your device. If you have their original copy, compare the two.",
        "Встановлюйте його, лише якщо він отриманий безпосередньо від компанії, що виготовила ваш пристрій. Якщо у вас є її оригінальна копія, порівняйте ці два файли.",
    ),
    (
        "We could only check part of this driver",
        "Ми змогли перевірити лише частину цього драйвера",
    ),
    (
        "Much of the file couldn't be read, so this check may have missed things.",
        "Значну частину файлу не вдалося прочитати, тож ця перевірка могла щось пропустити.",
    ),
    ("No warning signs found", "Тривожних ознак не знайдено"),
    (
        "We didn't find any abilities that are commonly misused, or anything unusual for a driver like this.",
        "Ми не знайшли ні можливостей, якими часто зловживають, ні нічого незвичного для драйвера такого типу.",
    ),
    (
        "If you have the original copy from the device maker's website, compare the two to make sure this one wasn't changed.",
        "Якщо у вас є оригінальна копія із сайту виробника пристрою, порівняйте ці два файли, щоб переконатися, що цей не змінили.",
    ),
    (
        "We could only see part of this driver, so this check may have missed things.",
        "Ми бачили лише частину цього драйвера, тож ця перевірка могла щось пропустити.",
    ),
    (
        "Problem with the original file: {problem}",
        "Проблема з оригінальним файлом: {problem}",
    ),
    ("These are exactly the same file", "Це точно той самий файл"),
    (
        "Your file is identical to the original, byte for byte.",
        "Ваш файл повністю збігається з оригіналом — до останнього байта.",
    ),
    (
        "If you trust where the original came from, this file is the same.",
        "Якщо ви довіряєте джерелу оригіналу, цей файл такий самий.",
    ),
    ("New: {ability}", "Нове: {ability}"),
    ("It matches the original", "Він збігається з оригіналом"),
    (
        "We found no meaningful differences from the copy you trust.",
        "Ми не знайшли суттєвих відмінностей від копії, якій ви довіряєте.",
    ),
    (
        "It can do the same things as the original, and nothing more.",
        "Він уміє те саме, що й оригінал, і нічого більше.",
    ),
    (
        "If you trust where the original came from, this file is fine to use in the same way.",
        "Якщо ви довіряєте джерелу оригіналу, цим файлом можна користуватися так само.",
    ),
    (
        "It does the same things as the original",
        "Він робить те саме, що й оригінал",
    ),
    (
        "The files aren't identical inside, which often happens when the same driver is simply built again.",
        "Усередині файли не однакові — так часто буває, коли той самий драйвер просто зібрали ще раз.",
    ),
    ("No new abilities.", "Нових можливостей немає."),
    (
        "No new ways for programs to talk to it.",
        "Нових способів, якими програми можуть до нього звертатися, немає.",
    ),
    (
        "If you trust where the original came from, this file looks like a different build of the same driver.",
        "Якщо ви довіряєте джерелу оригіналу, цей файл схожий на іншу збірку того самого драйвера.",
    ),
    (
        "Built differently, but no new abilities",
        "Зібраний інакше, але без нових можливостей",
    ),
    (
        "The inside is arranged differently from the original, which often happens when the same driver is built again with different settings.",
        "Усередині він влаштований інакше, ніж оригінал. Так часто буває, коли той самий драйвер збирають ще раз з іншими налаштуваннями.",
    ),
    (
        "Some of its code is arranged differently from the original.",
        "Частина його коду розташована інакше, ніж в оригіналі.",
    ),
    (
        "If you trust where the original came from, you can treat this as the same driver. If you have any doubt, use the original file instead.",
        "Якщо ви довіряєте джерелу оригіналу, можете вважати це тим самим драйвером. Якщо маєте сумніви, краще скористайтеся оригінальним файлом.",
    ),
    (
        "It contains code that isn't in the original.",
        "Він містить код, якого немає в оригіналі.",
    ),
    (
        "Some parts of the original are missing or different.",
        "Деяких частин оригіналу бракує або вони відрізняються.",
    ),
    (
        "Parts of it work differently from the original.",
        "Деякі його частини працюють інакше, ніж в оригіналі.",
    ),
    (
        "This file was changed in a risky way",
        "Цей файл змінили небезпечним чином",
    ),
    (
        "It can do things the original can't, and some of them could be misused.",
        "Він уміє те, чого не вміє оригінал, і дещо з цього можна використати на шкоду.",
    ),
    ("This file was changed", "Цей файл змінили"),
    (
        "It does more than the original. Nothing is clearly harmful, but it isn't the same driver the maker released.",
        "Він робить більше, ніж оригінал. Явно шкідливого нічого немає, але це не той драйвер, який випустив виробник.",
    ),
    (
        "Don't install this file. Get the driver directly from the device maker's website instead.",
        "Не встановлюйте цей файл. Натомість завантажте драйвер безпосередньо із сайту виробника пристрою.",
    ),
    (
        "These two files can't be compared",
        "Ці два файли не можна порівняти",
    ),
    (
        "They are different kinds of files, so comparing them wouldn't tell you anything.",
        "Це файли різного типу, тож їх порівняння нічого б не показало.",
    ),
    (
        "Make sure the second file is the original version of the same driver.",
        "Переконайтеся, що другий файл — оригінальна версія того самого драйвера.",
    ),
    (
        "We couldn't see enough to compare these files",
        "Ми не змогли побачити достатньо, щоб порівняти ці файли",
    ),
    (
        "Too much of one of the files couldn't be read.",
        "Значну частину одного з файлів не вдалося прочитати.",
    ),
    (
        "Only install the driver if it came directly from the company that made your device.",
        "Встановлюйте драйвер, лише якщо він отриманий безпосередньо від компанії, що виготовила ваш пристрій.",
    ),
    (
        "This file is known to be dangerous",
        "Відомо, що цей файл небезпечний",
    ),
    (
        "It appears on a list of drivers that are known to cause harm.",
        "Він є в списку драйверів, про які відомо, що вони завдають шкоди.",
    ),
    (
        "Don't install it. If it's already installed, ask someone you trust for help removing it.",
        "Не встановлюйте його. Якщо він уже встановлений, попросіть людину, якій довіряєте, допомогти його видалити.",
    ),
    ("We couldn't decide", "Ми не змогли дійти висновку"),
    (
        "The result wasn't clear enough to explain simply.",
        "Результат недостатньо чіткий, щоб пояснити його простими словами.",
    ),
    (
        "Ask someone with technical experience to look at the full report.",
        "Попросіть людину з технічним досвідом переглянути повний звіт.",
    ),
];

pub fn lookup(en: &str) -> Option<&'static str> {
    UK.iter().find(|(e, _)| *e == en).map(|(_, u)| *u)
}

/// "N new kinds of requests" with Ukrainian plural agreement.
pub fn new_requests(n: usize) -> String {
    let (m10, m100) = (n % 10, n % 100);
    let phrase = if m10 == 1 && m100 != 11 {
        "новий вид запиту, якого"
    } else if (2..=4).contains(&m10) && !(12..=14).contains(&m100) {
        "нові види запитів, яких"
    } else {
        "нових видів запитів, яких"
    };
    format!("Програми можуть надсилати йому {n} {phrase} оригінал не приймає.")
}

#[cfg(test)]
mod tests {
    #[test]
    fn plural_forms() {
        assert!(super::new_requests(1).contains("1 новий вид запиту, якого"));
        assert!(super::new_requests(3).contains("3 нові види запитів"));
        assert!(super::new_requests(5).contains("5 нових видів запитів"));
        assert!(super::new_requests(11).contains("11 нових видів"));
        assert!(super::new_requests(22).contains("22 нові види"));
    }

    #[test]
    fn no_duplicate_keys() {
        let mut seen = std::collections::BTreeSet::new();
        for (e, _) in super::UK {
            assert!(seen.insert(*e), "duplicate entry: {e}");
        }
    }
}
