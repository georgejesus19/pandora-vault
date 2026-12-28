lista = [{"nome": "george", "idade": 21, "genero":"M"},
         {"nome": "jorge", "idade": 23, "genero":"M"}]

nomes = ["george", "jorge"]
idades = [21, 23]
for i, dado in enumerate(lista):
    if dado["nome"] == nomes[i]:
        print("boa nome")
    if dado["idade"] == idades[i]:
        print("boa idade")