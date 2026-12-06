// Drag-and-drop для загрузки файла
const dropzone = document.getElementById('dropzone');
const fileInput = document.getElementById('fileInput');
const fileLabel = document.getElementById('fileLabel');

if (fileInput && fileLabel) {
    fileInput.addEventListener('change', () => {
        if (fileInput.files.length) {
            fileLabel.textContent = 'Выбрано: ' + fileInput.files[0].name;
        }
    });

    ['dragover', 'dragenter'].forEach(e => {
        dropzone.addEventListener(e, ev => {
            ev.preventDefault();
            dropzone.classList.add('dragover');
        });
    });

    ['dragleave', 'drop'].forEach(e => {
        dropzone.addEventListener(e, ev => {
            ev.preventDefault();
            dropzone.classList.remove('dragover');
        });
    });

    dropzone.addEventListener('drop', ev => {
        fileInput.files = ev.dataTransfer.files;
        fileLabel.textContent = 'Выбрано: ' + fileInput.files[0].name;
    });
}

// Функция установки срока жизни
function setTtl(seconds) {
    const ttlInput = document.getElementById('ttlInput');
    if (ttlInput) {
        ttlInput.value = seconds;
    }
}

// Функция копирования ссылки
function copyLink() {
    const f = document.getElementById('linkField');
    if (f) {
        f.select();
        document.execCommand('copy');
        event.target.textContent = '✓ Скопировано';
    }
}